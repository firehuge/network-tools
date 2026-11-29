/* Built-in sample designs: synthetic documentation addresses only. */
(function (root, factory) {
  const S = factory();
  if (typeof module === "object" && module.exports) module.exports = S; else root.ITM_SAMPLES = S;
})(typeof self !== "undefined" ? self : this, function () {
  "use strict";
  return {
    "forti-palo-bp": {
      label: "FortiGate <-> PAN-OS firewall, best practice",
      model: {
        version: 1, name: "BR1-HQ", profile: "best-practice", natT: false, dpd: true, mgmtNets: ["172.16.1.0/24"],
        routing: { type: "static", bgp: { asA: 65001, asB: 65002, advertise: true } },
        sides: [
          { vendor: "fortigate", label: "", caps: "fortigate-74", underlayIf: "wan1", underlayIp: "198.51.100.1/30",
            tunnelIf: "BR1-HQ", tunnelIp: "169.254.10.1/30", localNets: ["10.1.0.0/24"], lanIf: "internal", vdom: "root", testLoopback: null, blackhole: true },
          { vendor: "panos", label: "", caps: "panos-11", underlayIf: "ethernet1/1", underlayIp: "198.51.100.2/30",
            tunnelIf: "tunnel.10", tunnelIp: "169.254.10.2/30", localNets: ["10.2.0.0/24"], zoneLan: "trust", zoneVpn: "VPN",
            vr: "default", vsys: "vsys1", multiVsys: false, mgmtProfile: "", testLoopback: null },
        ],
      },
    },
    "forti-palo-fips": {
      label: "FortiGate <-> PAN-OS firewall, FIPS 140-3 aligned",
      model: {
        version: 1, name: "FIPS-1", profile: "fips", natT: false, dpd: true, mgmtNets: ["172.16.1.0/24"],
        routing: { type: "static", bgp: { asA: 65001, asB: 65002, advertise: true } },
        sides: [
          { vendor: "fortigate", label: "", caps: "fortigate-74-strong", underlayIf: "port1", underlayIp: "203.0.113.1/29",
            tunnelIf: "FIPS-1", tunnelIp: "169.254.20.1/30", localNets: ["10.10.0.0/16"], lanIf: "port2", vdom: "root", testLoopback: null, blackhole: true },
          { vendor: "panos", label: "", caps: "panos-11", underlayIf: "ethernet1/1", underlayIp: "203.0.113.2/29",
            tunnelIf: "tunnel.20", tunnelIp: "169.254.20.2/30", localNets: ["10.20.0.0/16"], zoneLan: "trust", zoneVpn: "VPN",
            vr: "default", vsys: "vsys1", multiVsys: false, mgmtProfile: "", testLoopback: null },
        ],
      },
    },
    "palo-panorama": {
      label: "PAN-OS firewall <-> Panorama-managed VM-Series",
      model: {
        version: 1, name: "DC-CLOUD", profile: "best-practice", natT: false, dpd: true, mgmtNets: [],
        routing: { type: "static", bgp: { asA: 65010, asB: 65020, advertise: true } },
        sides: [
          { vendor: "panos", label: "", caps: "panos-11", underlayIf: "ethernet1/1", underlayIp: "192.0.2.1/29",
            tunnelIf: "tunnel.30", tunnelIp: "169.254.30.1/30", localNets: ["10.30.0.0/24"], zoneLan: "trust", zoneVpn: "VPN",
            vr: "default", vsys: "vsys1", multiVsys: false, mgmtProfile: "", testLoopback: null },
          { vendor: "panorama", label: "", caps: "panos-11", underlayIf: "ethernet1/1", underlayIp: "192.0.2.2/29",
            tunnelIf: "tunnel.30", tunnelIp: "169.254.30.2/30", localNets: ["10.40.0.0/24"], zoneLan: "trust", zoneVpn: "VPN",
            vr: "default", vsys: "vsys1", multiVsys: false, mgmtProfile: "", template: "TPL-NET", templateStack: "TS-CLOUD", deviceGroup: "DG-CLOUD", testLoopback: null },
        ],
      },
    },
    "forti-ftd": {
      label: "FortiGate <-> Cisco FTD (FDM), route-based VTI",
      model: {
        version: 1, name: "FG-FTD", profile: "best-practice", natT: false, dpd: true, mgmtNets: [],
        routing: { type: "static", bgp: { asA: 65001, asB: 65003, advertise: true } },
        sides: [
          { vendor: "fortigate", label: "", caps: "fortigate-74", underlayIf: "wan1", underlayIp: "198.51.100.9/29",
            tunnelIf: "FG-FTD", tunnelIp: "169.254.40.1/30", localNets: ["10.50.0.0/24"], lanIf: "internal", vdom: "root", testLoopback: null, blackhole: true },
          { vendor: "ftd", label: "", caps: "ftd-licensed", underlayIf: "outside", underlayIp: "198.51.100.10/29",
            tunnelIf: "1", tunnelIp: "169.254.40.2/30", localNets: ["10.60.0.0/24"], zoneLan: "inside_zone", zoneVpn: "VPN", testLoopback: null },
        ],
      },
    },
    "palo-iosxe": {
      label: "PAN-OS firewall <-> Cisco IOS XE (Catalyst 8000V), IKEv2 VTI",
      model: {
        version: 1, name: "PA-C8K", profile: "best-practice", natT: false, dpd: true, mgmtNets: [],
        routing: { type: "static", bgp: { asA: 65001, asB: 65004, advertise: true } },
        sides: [
          { vendor: "panos", label: "", caps: "panos-11", underlayIf: "ethernet1/1", underlayIp: "198.51.100.17/29",
            tunnelIf: "tunnel.40", tunnelIp: "169.254.50.1/30", localNets: ["10.70.0.0/24"], zoneLan: "trust", zoneVpn: "VPN",
            vr: "default", vsys: "vsys1", multiVsys: false, mgmtProfile: "", testLoopback: null },
          { vendor: "iosxe", label: "", caps: "iosxe-17", underlayIf: "GigabitEthernet2", underlayIp: "198.51.100.18/29",
            tunnelIf: "Tunnel40", tunnelIp: "169.254.50.2/30", localNets: ["10.80.0.0/24"], vrf: "", testLoopback: null, blackhole: true },
        ],
      },
    },
    "forti-ftd-bgp": {
      label: "FortiGate <-> Cisco FTD (FDM), eBGP over the VTI",
      model: {
        version: 1, name: "FG-FTDB", profile: "best-practice", natT: false, dpd: true, mgmtNets: [],
        routing: { type: "bgp", bgp: { asA: 65001, asB: 65003, advertise: true } },
        sides: [
          { vendor: "fortigate", label: "", caps: "fortigate-74", underlayIf: "wan1", underlayIp: "198.51.100.25/29",
            tunnelIf: "FG-FTDB", tunnelIp: "169.254.60.1/30", localNets: ["10.90.0.0/24"], lanIf: "internal", vdom: "root", testLoopback: null, blackhole: true },
          { vendor: "ftd", label: "", caps: "ftd-licensed", underlayIf: "outside", underlayIp: "198.51.100.26/29",
            tunnelIf: "2", tunnelIp: "169.254.60.2/30", localNets: ["10.91.0.0/24"], zoneLan: "inside_zone", zoneVpn: "VPN", testLoopback: null },
        ],
      },
    },
    "palo-iosxe-bgp": {
      label: "PAN-OS firewall <-> Cisco IOS XE, eBGP over the VTI",
      model: {
        version: 1, name: "PA-C8KB", profile: "best-practice", natT: false, dpd: true, mgmtNets: [],
        routing: { type: "bgp", bgp: { asA: 65001, asB: 65004, advertise: true } },
        sides: [
          { vendor: "panos", label: "", caps: "panos-11", underlayIf: "ethernet1/1", underlayIp: "198.51.100.33/29",
            tunnelIf: "tunnel.41", tunnelIp: "169.254.70.1/30", localNets: ["10.92.0.0/24"], zoneLan: "trust", zoneVpn: "VPN",
            vr: "default", vsys: "vsys1", multiVsys: false, mgmtProfile: "", testLoopback: null },
          { vendor: "iosxe", label: "", caps: "iosxe-17", underlayIf: "GigabitEthernet2", underlayIp: "198.51.100.34/29",
            tunnelIf: "Tunnel41", tunnelIp: "169.254.70.2/30", localNets: ["10.93.0.0/24"], vrf: "", testLoopback: null, blackhole: true },
        ],
      },
    },
    "forti-routeros": {
      label: "FortiGate <-> MikroTik RouterOS 7, IKEv2 (policy-based on the MikroTik side)",
      model: {
        version: 1, name: "FG-ROS", profile: "best-practice", natT: false, dpd: true, mgmtNets: [],
        routing: { type: "static", bgp: { asA: 65001, asB: 65005, advertise: true } },
        sides: [
          { vendor: "fortigate", label: "", caps: "fortigate-74", underlayIf: "wan1", underlayIp: "198.51.100.41/29",
            tunnelIf: "FG-ROS", tunnelIp: "169.254.80.1/30", localNets: ["10.94.0.0/24"], lanIf: "internal", vdom: "root", testLoopback: null, blackhole: true },
          { vendor: "routeros", label: "", caps: "routeros-7", underlayIf: "ether1", underlayIp: "198.51.100.42/29",
            tunnelIf: "tunnel.80", tunnelIp: "169.254.80.2/30", localNets: ["10.95.0.0/24"], testLoopback: null, blackhole: true },
        ],
      },
    },
    "palo-vyos-bgp": {
      label: "PAN-OS firewall <-> VyOS, eBGP over the VTI",
      model: {
        version: 1, name: "PA-VYOS", profile: "best-practice", natT: false, dpd: true, mgmtNets: [],
        routing: { type: "bgp", bgp: { asA: 65001, asB: 65006, advertise: true } },
        sides: [
          { vendor: "panos", label: "", caps: "panos-11", underlayIf: "ethernet1/1", underlayIp: "198.51.100.49/29",
            tunnelIf: "tunnel.42", tunnelIp: "169.254.90.1/30", localNets: ["10.96.0.0/24"], zoneLan: "trust", zoneVpn: "VPN",
            vr: "default", vsys: "vsys1", multiVsys: false, mgmtProfile: "", testLoopback: null },
          { vendor: "vyos", label: "", caps: "vyos-rolling", underlayIf: "eth1", underlayIp: "198.51.100.50/29",
            tunnelIf: "vti42", tunnelIp: "169.254.90.2/30", localNets: ["10.97.0.0/24"], testLoopback: null, blackhole: true },
        ],
      },
    },
    // phase 4: simulated vendors (built from vendor docs, see docs/TESTING.md)
    "sim-junos-bgp": {
      label: "FortiGate <-> Juniper SRX, eBGP over st0 (simulated)",
      model: {"version":1,"name":"SIM-JUNOS","profile":"best-practice","natT":false,"dpd":true,"mgmtNets":["192.0.2.0/24"],"natExempt":false,"existingTunnel":false,"routing":{"type":"bgp","bgp":{"asA":65001,"asB":65101,"advertise":true}},"sides":[{"vendor":"fortigate","label":"Sim FortiGate","caps":"fortigate-74","underlayIf":"port1","underlayIp":"203.0.113.5/30","tunnelIf":"SIM-T1","tunnelIp":"169.254.101.1/30","localNets":["10.101.1.0/24"],"vdom":"root","lanIf":"port2","blackhole":true},{"vendor":"junos","label":"Sim SRX","caps":"junos-srx","underlayIf":"ge-0/0/0.0","tunnelIf":"st0.10","zoneLan":"trust","underlayIp":"203.0.113.6/30","tunnelIp":"169.254.101.2/30","localNets":["10.101.2.0/24"]}]},
    },
    "sim-asa": {
      label: "FortiGate <-> Cisco ASAv, route-based VTI (simulated)",
      model: {"version":1,"name":"SIM-ASA","profile":"best-practice","natT":false,"dpd":true,"mgmtNets":["192.0.2.0/24"],"natExempt":false,"existingTunnel":false,"routing":{"type":"static","bgp":{"asA":65001,"asB":65102,"advertise":true}},"sides":[{"vendor":"fortigate","label":"Sim FortiGate","caps":"fortigate-74","underlayIf":"port1","underlayIp":"203.0.113.9/30","tunnelIf":"SIM-T2","tunnelIp":"169.254.102.1/30","localNets":["10.102.1.0/24"],"vdom":"root","lanIf":"port2","blackhole":true},{"vendor":"asa","label":"Sim ASAv","caps":"asa-9","underlayIf":"outside","tunnelIf":"Tunnel10","zoneLan":"inside","underlayIp":"203.0.113.10/30","tunnelIp":"169.254.102.2/30","localNets":["10.102.2.0/24"]}]},
    },
    "sim-asa-policy": {
      label: "PAN-OS (proxy IDs) <-> Cisco ASAv crypto map, policy-based (simulated)",
      model: {"version":1,"name":"SIM-ASAPOLIC","profile":"best-practice","natT":false,"dpd":true,"mgmtNets":["192.0.2.0/24"],"natExempt":false,"existingTunnel":false,"routing":{"type":"static","bgp":{"asA":65001,"asB":65103,"advertise":true}},"sides":[{"vendor":"panos","label":"Sim PA proxy-ID","caps":"panos-11","underlayIf":"ethernet1/1","underlayIp":"203.0.113.13/30","tunnelIf":"tunnel.20","tunnelIp":"169.254.103.1/30","localNets":["10.103.1.0/24"],"zoneLan":"trust","vr":"default","vsys":"vsys1","mgmtProfile":"ITM-PING","proxyIds":[{"name":"P1","local":"10.103.1.0/24","remote":"10.103.2.0/24"}]},{"vendor":"asa","label":"Sim ASAv crypto map","caps":"asa-9","underlayIf":"outside","tunnelIf":"Tunnel10","zoneLan":"inside","policyBased":true,"underlayIp":"203.0.113.14/30","tunnelIp":"169.254.103.2/30","localNets":["10.103.2.0/24"]}]},
    },
    "sim-checkpoint": {
      label: "FortiGate <-> Check Point VTI (simulated)",
      model: {"version":1,"name":"SIM-CHECKPOI","profile":"best-practice","natT":false,"dpd":true,"mgmtNets":["192.0.2.0/24"],"natExempt":false,"existingTunnel":false,"routing":{"type":"static","bgp":{"asA":65001,"asB":65105,"advertise":true}},"sides":[{"vendor":"fortigate","label":"Sim FortiGate","caps":"fortigate-74","underlayIf":"port1","underlayIp":"203.0.113.21/30","tunnelIf":"SIM-T5","tunnelIp":"169.254.105.1/30","localNets":["10.105.1.0/24"],"vdom":"root","lanIf":"port2","blackhole":true},{"vendor":"checkpoint","label":"Sim Check Point","caps":"checkpoint-r81","underlayIf":"eth1","tunnelIf":"10","underlayIp":"203.0.113.22/30","tunnelIp":"169.254.105.2/30","localNets":["10.105.2.0/24"]}]},
    },
    "sim-sophos-bgp": {
      label: "FortiGate <-> Sophos Firewall xfrm, eBGP (simulated)",
      model: {"version":1,"name":"SIM-SOPHOS","profile":"best-practice","natT":false,"dpd":true,"mgmtNets":["192.0.2.0/24"],"natExempt":false,"existingTunnel":false,"routing":{"type":"bgp","bgp":{"asA":65001,"asB":65106,"advertise":true}},"sides":[{"vendor":"fortigate","label":"Sim FortiGate","caps":"fortigate-74","underlayIf":"port1","underlayIp":"203.0.113.25/30","tunnelIf":"SIM-T6","tunnelIp":"169.254.106.1/30","localNets":["10.106.1.0/24"],"vdom":"root","lanIf":"port2","blackhole":true},{"vendor":"sophos","label":"Sim Sophos","caps":"sophos-sfos","underlayIf":"PortB","tunnelIf":"xfrm1","zoneLan":"LAN","underlayIp":"203.0.113.26/30","tunnelIp":"169.254.106.2/30","localNets":["10.106.2.0/24"]}]},
    },
    "sim-sonicwall": {
      label: "FortiGate <-> SonicWall tunnel interface (simulated)",
      model: {"version":1,"name":"SIM-SONICWAL","profile":"best-practice","natT":false,"dpd":true,"mgmtNets":["192.0.2.0/24"],"natExempt":false,"existingTunnel":false,"routing":{"type":"static","bgp":{"asA":65001,"asB":65107,"advertise":true}},"sides":[{"vendor":"fortigate","label":"Sim FortiGate","caps":"fortigate-74","underlayIf":"port1","underlayIp":"203.0.113.29/30","tunnelIf":"SIM-T7","tunnelIp":"169.254.107.1/30","localNets":["10.107.1.0/24"],"vdom":"root","lanIf":"port2","blackhole":true},{"vendor":"sonicwall","label":"Sim SonicWall","caps":"sonicos-7","underlayIf":"X1","tunnelIf":"SIM_TI","zoneLan":"LAN","underlayIp":"203.0.113.30/30","tunnelIp":"169.254.107.2/30","localNets":["10.107.2.0/24"]}]},
    },
    "sim-forcepoint": {
      label: "FortiGate <-> Forcepoint NGFW route-based (simulated)",
      model: {"version":1,"name":"SIM-FORCEPOI","profile":"best-practice","natT":false,"dpd":true,"mgmtNets":["192.0.2.0/24"],"natExempt":false,"existingTunnel":false,"routing":{"type":"static","bgp":{"asA":65001,"asB":65108,"advertise":true}},"sides":[{"vendor":"fortigate","label":"Sim FortiGate","caps":"fortigate-74","underlayIf":"port1","underlayIp":"203.0.113.33/30","tunnelIf":"SIM-T8","tunnelIp":"169.254.108.1/30","localNets":["10.108.1.0/24"],"vdom":"root","lanIf":"port2","blackhole":true},{"vendor":"forcepoint","label":"Sim Forcepoint","caps":"forcepoint-7","underlayIf":"Interface 0","tunnelIf":"1000","underlayIp":"203.0.113.34/30","tunnelIp":"169.254.108.2/30","localNets":["10.108.2.0/24"]}]},
    },
    "sim-barracuda-bgp": {
      label: "FortiGate <-> Barracuda CloudGen, eBGP (simulated)",
      model: {"version":1,"name":"SIM-BARRACUD","profile":"best-practice","natT":false,"dpd":true,"mgmtNets":["192.0.2.0/24"],"natExempt":false,"existingTunnel":false,"routing":{"type":"bgp","bgp":{"asA":65001,"asB":65109,"advertise":true}},"sides":[{"vendor":"fortigate","label":"Sim FortiGate","caps":"fortigate-74","underlayIf":"port1","underlayIp":"203.0.113.37/30","tunnelIf":"SIM-T9","tunnelIp":"169.254.109.1/30","localNets":["10.109.1.0/24"],"vdom":"root","lanIf":"port2","blackhole":true},{"vendor":"barracuda","label":"Sim Barracuda","caps":"barracuda-cgf","underlayIf":"port1","tunnelIf":"vpnr10","underlayIp":"203.0.113.38/30","tunnelIp":"169.254.109.2/30","localNets":["10.109.2.0/24"]}]},
    },
    "sim-unifi": {
      label: "FortiGate <-> UniFi Gateway route-based (simulated)",
      model: {"version":1,"name":"SIM-UNIFI","profile":"best-practice","natT":false,"dpd":true,"mgmtNets":["192.0.2.0/24"],"natExempt":false,"existingTunnel":false,"routing":{"type":"static","bgp":{"asA":65001,"asB":65113,"advertise":true}},"sides":[{"vendor":"fortigate","label":"Sim FortiGate","caps":"fortigate-74","underlayIf":"port1","underlayIp":"203.0.113.53/30","tunnelIf":"SIM-T13","tunnelIp":"169.254.113.1/30","localNets":["10.113.1.0/24"],"vdom":"root","lanIf":"port2","blackhole":true},{"vendor":"unifi","label":"Sim UniFi","caps":"unifi-network","underlayIf":"WAN1","tunnelIf":"vti64","underlayIp":"203.0.113.54/30","tunnelIp":"169.254.113.2/30","localNets":["10.113.2.0/24"]}]},
    },
    "sim-unifi-bgp": {
      label: "FortiGate <-> UniFi Gateway, eBGP (simulated)",
      model: {"version":1,"name":"SIM-UNIFI-BGP","profile":"best-practice","natT":false,"dpd":true,"mgmtNets":["192.0.2.0/24"],"natExempt":false,"existingTunnel":false,"routing":{"type":"bgp","bgp":{"asA":65001,"asB":65113,"advertise":true}},"sides":[{"vendor":"fortigate","label":"Sim FortiGate","caps":"fortigate-74","underlayIf":"port1","underlayIp":"203.0.113.53/30","tunnelIf":"SIM-T13","tunnelIp":"169.254.113.1/30","localNets":["10.113.1.0/24"],"vdom":"root","lanIf":"port2","blackhole":true},{"vendor":"unifi","label":"Sim UniFi","caps":"unifi-network","underlayIf":"WAN1","tunnelIf":"vti64","underlayIp":"203.0.113.54/30","tunnelIp":"169.254.113.2/30","localNets":["10.113.2.0/24"]}]},
    },
    "sim-edgerouter": {
      label: "FortiGate <-> EdgeRouter VTI (simulated)",
      model: {"version":1,"name":"SIM-EDGEROU","profile":"best-practice","natT":false,"dpd":true,"mgmtNets":["192.0.2.0/24"],"natExempt":false,"existingTunnel":false,"routing":{"type":"static","bgp":{"asA":65001,"asB":65114,"advertise":true}},"sides":[{"vendor":"fortigate","label":"Sim FortiGate","caps":"fortigate-74","underlayIf":"port1","underlayIp":"203.0.113.57/30","tunnelIf":"SIM-T14","tunnelIp":"169.254.114.1/30","localNets":["10.114.1.0/24"],"vdom":"root","lanIf":"port2","blackhole":true},{"vendor":"edgerouter","label":"Sim EdgeRouter","caps":"edgeos","underlayIf":"eth0","tunnelIf":"vti0","underlayIp":"203.0.113.58/30","tunnelIp":"169.254.114.2/30","localNets":["10.114.2.0/24"],"blackhole":true}]},
    },
    "sim-edgerouter-bgp": {
      label: "FortiGate <-> EdgeRouter, eBGP (simulated)",
      model: {"version":1,"name":"SIM-EDGEROU-BGP","profile":"best-practice","natT":false,"dpd":true,"mgmtNets":["192.0.2.0/24"],"natExempt":false,"existingTunnel":false,"routing":{"type":"bgp","bgp":{"asA":65001,"asB":65114,"advertise":true}},"sides":[{"vendor":"fortigate","label":"Sim FortiGate","caps":"fortigate-74","underlayIf":"port1","underlayIp":"203.0.113.57/30","tunnelIf":"SIM-T14","tunnelIp":"169.254.114.1/30","localNets":["10.114.1.0/24"],"vdom":"root","lanIf":"port2","blackhole":true},{"vendor":"edgerouter","label":"Sim EdgeRouter","caps":"edgeos","underlayIf":"eth0","tunnelIf":"vti0","underlayIp":"203.0.113.58/30","tunnelIp":"169.254.114.2/30","localNets":["10.114.2.0/24"],"blackhole":true}]},
    },
    "sim-pan-scm": {
      label: "FortiGate <-> PAN-OS via Strata Cloud Manager (simulated)",
      model: {"version":1,"name":"SIM-PANSCM","profile":"best-practice","natT":false,"dpd":true,"mgmtNets":["192.0.2.0/24"],"natExempt":false,"existingTunnel":false,"routing":{"type":"static","bgp":{"asA":65001,"asB":65112,"advertise":true}},"sides":[{"vendor":"fortigate","label":"Sim FortiGate","caps":"fortigate-74","underlayIf":"port1","underlayIp":"203.0.113.49/30","tunnelIf":"SIM-T12","tunnelIp":"169.254.112.1/30","localNets":["10.112.1.0/24"],"vdom":"root","lanIf":"port2","blackhole":true},{"vendor":"scm","label":"Sim PA via SCM","caps":"panos-11","underlayIf":"ethernet1/1","tunnelIf":"tunnel.10","zoneLan":"trust","vr":"default","mgmtProfile":"ITM-PING","folder":"Branch-East","osVersion":"11.1.4","underlayIp":"203.0.113.50/30","tunnelIp":"169.254.112.2/30","localNets":["10.112.2.0/24"]}]},
    },
    // ---- cloud and SASE peers (synthetic documentation addresses; the cloud side is generated from the provider's rules)
    "cloud-aws-forti-bgp": {
      label: "FortiGate <-> AWS Site-to-Site VPN (VGW), 2 tunnels, BGP",
      model: {
        version: 1, name: "AWS-1", profile: "best-practice", natT: false, dpd: true, mgmtNets: ["172.16.1.0/24"],
        routing: { type: "bgp", bgp: { asA: 65010, asB: 64512, advertise: true } },
        sides: [
          { vendor: "fortigate", label: "", caps: "fortigate-74", underlayIf: "wan1", underlayIp: "198.51.100.1/30",
            tunnelIf: "AWS-1", tunnelIp: "169.254.100.2/30", localNets: ["10.1.0.0/24"], lanIf: "internal", vdom: "root", testLoopback: null, blackhole: true },
          { vendor: "cloud", provider: "aws", variant: "vgw", caps: "cloud-aws", label: "", localNets: ["10.100.0.0/16"],
            tunnels: [{ publicIp: "203.0.113.10", inside: "169.254.100.0/30" }, { publicIp: "203.0.113.11", inside: "169.254.101.0/30" }],
            underlayIp: "203.0.113.10/32", tunnelIp: "169.254.100.0/30", testLoopback: null },
        ],
      },
    },
    "cloud-aws-tgw-palo-ecmp": {
      label: "PAN-OS <-> AWS transit gateway, 4 tunnels (2 connections), BGP ECMP",
      model: {
        version: 1, name: "AWS-TGW", profile: "fips", natT: false, dpd: true, mgmtNets: ["172.16.1.0/24"],
        routing: { type: "bgp", bgp: { asA: 65011, asB: 64513, advertise: true } },
        sides: [
          { vendor: "panos", label: "", caps: "panos-11", underlayIf: "ethernet1/1", underlayIp: "198.51.100.5/30",
            tunnelIf: "tunnel.21", tunnelIp: "169.254.110.2/30", localNets: ["10.2.0.0/24"], zoneLan: "trust", zoneVpn: "VPN",
            vr: "default", vsys: "vsys1", multiVsys: false, mgmtProfile: "", testLoopback: null },
          { vendor: "cloud", provider: "aws", variant: "tgw", caps: "cloud-aws", label: "", localNets: ["10.110.0.0/16"],
            tunnels: [{ publicIp: "203.0.113.20", inside: "169.254.110.0/30" }, { publicIp: "203.0.113.21", inside: "169.254.111.0/30" },
              { publicIp: "203.0.113.22", inside: "169.254.112.0/30" }, { publicIp: "203.0.113.23", inside: "169.254.113.0/30" }],
            underlayIp: "203.0.113.20/32", tunnelIp: "169.254.110.0/30", testLoopback: null },
        ],
      },
    },
    "cloud-azure-aa-forti": {
      label: "FortiGate <-> Azure VPN gateway, active-active, BGP (APIPA)",
      model: {
        version: 1, name: "AZ-1", profile: "best-practice", natT: false, dpd: true, mgmtNets: ["172.16.1.0/24"],
        routing: { type: "bgp", bgp: { asA: 65012, asB: 65515, advertise: true } },
        sides: [
          { vendor: "fortigate", label: "", caps: "fortigate-74", underlayIf: "wan1", underlayIp: "198.51.100.9/30",
            tunnelIf: "AZ-1", tunnelIp: "169.254.21.2/30", localNets: ["10.3.0.0/24"], lanIf: "internal", vdom: "root", testLoopback: null, blackhole: true },
          { vendor: "cloud", provider: "azure", variant: "active-active", caps: "cloud-azure", label: "", localNets: ["10.120.0.0/16"],
            tunnels: [{ publicIp: "203.0.113.30", inside: "169.254.21.0/30" }, { publicIp: "203.0.113.31", inside: "169.254.22.0/30" }],
            bgpLoopback: "169.254.21.250/32", underlayIp: "203.0.113.30/32", tunnelIp: "169.254.21.0/30", testLoopback: null },
        ],
      },
    },
    "cloud-gcp-iosxe": {
      label: "Cisco IOS XE <-> Google Cloud HA VPN, 2 tunnels, BGP",
      model: {
        version: 1, name: "GCP-1", profile: "best-practice", natT: false, dpd: true, mgmtNets: ["172.16.1.0/24"],
        routing: { type: "bgp", bgp: { asA: 65013, asB: 64514, advertise: true } },
        sides: [
          { vendor: "iosxe", label: "", caps: "iosxe-17", underlayIf: "GigabitEthernet2", underlayIp: "198.51.100.13/30",
            tunnelIf: "Tunnel30", tunnelIp: "169.254.130.2/30", localNets: ["10.4.0.0/24"], vrf: "", ikePolicy: "", testLoopback: null, blackhole: true },
          { vendor: "cloud", provider: "gcp", variant: "ha", caps: "cloud-gcp", label: "", localNets: ["10.130.0.0/16"],
            tunnels: [{ publicIp: "203.0.113.40", inside: "169.254.130.0/30" }, { publicIp: "203.0.113.41", inside: "169.254.131.0/30" }],
            underlayIp: "203.0.113.40/32", tunnelIp: "169.254.130.0/30", testLoopback: null },
        ],
      },
    },
    "cloud-oci-vyos": {
      label: "VyOS <-> Oracle Cloud Site-to-Site VPN v2, 2 tunnels, BGP",
      model: {
        version: 1, name: "OCI-1", profile: "best-practice", natT: false, dpd: true, mgmtNets: [],
        routing: { type: "bgp", bgp: { asA: 65014, asB: 31898, advertise: true } },
        sides: [
          { vendor: "vyos", label: "", caps: "vyos-rolling", underlayIf: "eth1", underlayIp: "198.51.100.17/30",
            tunnelIf: "vti40", tunnelIp: "10.255.250.2/30", localNets: ["10.5.0.0/24"], testLoopback: null, blackhole: true },
          { vendor: "cloud", provider: "oci", variant: "v2", caps: "cloud-oci", label: "", localNets: ["10.140.0.0/16"],
            tunnels: [{ publicIp: "203.0.113.50", inside: "10.255.250.0/30" }, { publicIp: "203.0.113.51", inside: "10.255.250.4/30" }],
            underlayIp: "203.0.113.50/32", tunnelIp: "10.255.250.0/30", testLoopback: null },
        ],
      },
    },
    "cloud-ibm-pfsense": {
      label: "pfSense <-> IBM Cloud VPC VPN (route-based), 2 tunnels, static",
      model: {
        version: 1, name: "IBM-1", profile: "best-practice", natT: false, dpd: true, mgmtNets: [],
        routing: { type: "static", bgp: { asA: 65015, asB: 64520, advertise: true } },
        sides: [
          { vendor: "pfsense", label: "", caps: "pfsense-2", underlayIf: "wan", underlayIp: "198.51.100.21/30",
            tunnelIf: "ipsec1", tunnelIp: "169.254.150.2/30", localNets: ["10.6.0.0/24"], testLoopback: null, blackhole: true },
          { vendor: "cloud", provider: "ibm", variant: "route", caps: "cloud-ibm", label: "", localNets: ["10.150.0.0/16"],
            tunnels: [{ publicIp: "203.0.113.60", inside: "169.254.150.0/30" }, { publicIp: "203.0.113.61", inside: "169.254.151.0/30" }],
            underlayIp: "203.0.113.60/32", tunnelIp: "169.254.150.0/30", testLoopback: null },
        ],
      },
    },
    "cloud-zscaler-forti": {
      label: "FortiGate <-> Zscaler ZIA (internet forwarding), primary + secondary ZEN",
      model: {
        version: 1, name: "ZIA-1", profile: "best-practice", natT: true, dpd: true, mgmtNets: ["172.16.1.0/24"],
        routing: { type: "static", bgp: { asA: 65016, asB: 65000, advertise: false } },
        sides: [
          { vendor: "fortigate", label: "", caps: "fortigate-74", underlayIf: "wan1", underlayIp: "198.51.100.25/30", wanGateway: "198.51.100.26",
            tunnelIf: "ZIA-1", tunnelIp: "169.254.160.2/30", localNets: ["10.7.0.0/24"], lanIf: "internal", vdom: "root", testLoopback: null, blackhole: false },
          { vendor: "cloud", provider: "zscaler", variant: "zia", caps: "cloud-zscaler", label: "", localNets: [], credentialType: "IP",
            tunnels: [{ publicIp: "203.0.113.70", inside: "169.254.160.0/30" }, { publicIp: "203.0.113.71", inside: "169.254.161.0/30" }],
            underlayIp: "203.0.113.70/32", tunnelIp: "169.254.160.0/30", testLoopback: null },
        ],
      },
    },
    "cloud-prisma-palo-rn": {
      label: "PAN-OS <-> Prisma Access remote network, 2 tunnels, BGP",
      model: {
        version: 1, name: "PRISMA-1", profile: "best-practice", natT: false, dpd: true, mgmtNets: ["172.16.1.0/24"],
        routing: { type: "bgp", bgp: { asA: 65017, asB: 65534, advertise: true } },
        sides: [
          { vendor: "panos", label: "", caps: "panos-11", underlayIf: "ethernet1/1", underlayIp: "198.51.100.29/30",
            tunnelIf: "tunnel.50", tunnelIp: "10.255.251.2/30", localNets: ["10.8.0.0/24"], zoneLan: "trust", zoneVpn: "VPN",
            vr: "default", vsys: "vsys1", multiVsys: false, mgmtProfile: "", testLoopback: null },
          { vendor: "cloud", provider: "prisma", variant: "rn", caps: "cloud-prisma", label: "", localNets: ["10.160.0.0/16"],
            tunnels: [{ publicIp: "203.0.113.80", inside: "10.255.251.0/30" }, { publicIp: "203.0.113.81", inside: "10.255.251.4/30" }],
            underlayIp: "203.0.113.80/32", tunnelIp: "10.255.251.0/30", testLoopback: null },
        ],
      },
    },
  };
});
