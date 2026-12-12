"""SNMP vendor library: per-vendor paste-ready v3 authPriv (SHA/AES-128) + v2c configs restricted to the MMIT server,
vendor OIDs to poll, and the preferred API integration where SNMP is weak. Placeholders: {S} server IP, {U} v3 user,
{A}/{P} auth/priv secrets (never filled in - typed on the device), {C} community."""
import asyncio
STD = [("sysDescr", "1.3.6.1.2.1.1.1.0"), ("sysUpTime", "1.3.6.1.2.1.1.3.0"), ("sysName", "1.3.6.1.2.1.1.5.0"), ("ifOperStatus (walk)", "1.3.6.1.2.1.2.2.1.8"),
       ("ifHCInOctets (walk)", "1.3.6.1.2.1.31.1.1.1.6"), ("entPhysicalSerialNum (walk)", "1.3.6.1.2.1.47.1.1.1.1.11")]
HR = [("hrProcessorLoad (walk)", "1.3.6.1.2.1.25.3.3.1.2"), ("hrStorageUsed (walk)", "1.3.6.1.2.1.25.2.3.1.6")]
UCD = [("ssCpuIdle", "1.3.6.1.4.1.2021.11.11.0"), ("memAvailReal", "1.3.6.1.4.1.2021.4.6.0"), ("laLoad.1", "1.3.6.1.4.1.2021.10.1.3.1")]
NETSNMP_V3 = """# /etc/snmp/snmpd.conf  (apt install snmpd | dnf install net-snmp)
agentaddress udp:161
createUser {U} SHA "{A}" AES "{P}"
view   mmit included .1
rouser {U} priv -V mmit
# restrict to MMIT server
com2sec -Cn ctx notused {S}/32 notused
# firewall: allow UDP 161 only from {S}
#   firewalld: firewall-cmd --permanent --add-rich-rule='rule family=ipv4 source address={S}/32 port port=161 protocol=udp accept' && firewall-cmd --reload
#   ufw: ufw allow from {S} to any port 161 proto udp
systemctl restart snmpd"""
NETSNMP_V2 = """# /etc/snmp/snmpd.conf
agentaddress udp:161
rocommunity {C} {S}/32
systemctl restart snmpd"""
V = {}
def add(key, label, cat, v3, v2, oids=(), notes="", api="", hr=False):
    V[key] = dict(key=key, label=label, cat=cat, v3=v3, v2=v2, oids=list(STD) + (HR if hr else []) + list(oids), notes=notes, api=api)

# ---------------- Firewalls / security ----------------
add("paloalto", "Palo Alto Networks PAN-OS / Panorama", "Firewall",
"""set deviceconfig system snmp-setting snmp-system location "DC1"
set deviceconfig system snmp-setting access-setting version v3 views mmit view all oid 1.3.6.1 option include mask 0xf0
set deviceconfig system snmp-setting access-setting version v3 users {U} view mmit authpwd {A} privpwd {P}
set deviceconfig system service disable-snmp no
set deviceconfig system permitted-ip {S}
commit""",
"""set deviceconfig system snmp-setting access-setting version v2c snmp-community-string {C}
set deviceconfig system service disable-snmp no
set deviceconfig system permitted-ip {S}
commit""",
[("panSysSwVersion", "1.3.6.1.4.1.25461.2.1.2.1.1.0"), ("panSessionActive", "1.3.6.1.4.1.25461.2.1.2.3.3.0"), ("panSessionUtilization", "1.3.6.1.4.1.25461.2.1.2.3.1.0"),
 ("panSysHAState", "1.3.6.1.4.1.25461.2.1.2.1.11.0"), ("panGPGWUtilizationActiveTunnels", "1.3.6.1.4.1.25461.2.1.2.5.1.3.0")],
"PAN-OS uses SHA-1/AES-128 for v3 by default; PAN-OS 10+ supports SHA-256/AES-256. permitted-ip also limits HTTPS/SSH — include your admin subnets too.",
"Prefer the XML/REST API (Add Device → Palo Alto → API key) for config backup, compliance checks, threat/content versions and HA state.")
add("fortigate", "Fortinet FortiGate (FortiOS)", "Firewall",
"""config system snmp sysinfo
    set status enable
end
config system snmp user
    edit "{U}"
        set notify-hosts {S}
        set query-hosts {S}
        set security-level auth-priv
        set auth-proto sha256
        set auth-pwd {A}
        set priv-proto aes256
        set priv-pwd {P}
    next
end
config system interface
    edit "mgmt"
        append allowaccess snmp
    next
end""",
"""config system snmp community
    edit 1
        set name "{C}"
        config hosts
            edit 1
                set ip {S} 255.255.255.255
            next
        end
    next
end""",
[("fgSysVersion", "1.3.6.1.4.1.12356.101.4.1.1.0"), ("fgSysCpuUsage", "1.3.6.1.4.1.12356.101.4.1.3.0"), ("fgSysMemUsage", "1.3.6.1.4.1.12356.101.4.1.4.0"),
 ("fgSysSesCount", "1.3.6.1.4.1.12356.101.4.1.8.0"), ("fgHaSystemMode", "1.3.6.1.4.1.12356.101.13.1.1.0"), ("fgVpnTunEntStatus (walk)", "1.3.6.1.4.1.12356.101.12.2.2.1.20")],
"Interface name may be port1/mgmt1 — append snmp to the management interface only. VDOM mode: configure under 'config global'.",
"FortiOS REST API (Add Device → Fortinet → API token) gives config backup and firmware/compliance data.")
add("fortianalyzer", "Fortinet FortiManager / FortiAnalyzer", "Firewall",
"""config system snmp sysinfo
    set status enable
end
config system snmp user
    edit "{U}"
        set queries enable
        set query-port 161
        set notify-hosts {S}
        set security-level auth-priv
        set auth-proto sha
        set auth-pwd {A}
        set priv-proto aes
        set priv-pwd {P}
    next
end""",
"""config system snmp community
    edit 1
        set name "{C}"
        config hosts
            edit 1
                set ip {S} 255.255.255.255
            next
        end
    next
end""",
[("fmDeviceEntVersion", "1.3.6.1.4.1.12356.103.2.1.1.0"), ("fmSysCpuUsage", "1.3.6.1.4.1.12356.103.2.1.2.0"), ("fmSysMemUsed", "1.3.6.1.4.1.12356.103.2.1.3.0")],
"", "JSON-RPC API for ADOM/device inventory.")
add("asa", "Cisco ASA / FTD (LINA)", "Firewall",
"""snmp-server group MMIT v3 priv
snmp-server user {U} MMIT v3 auth sha {A} priv aes 128 {P}
snmp-server host management {S} version 3 {U}
snmp-server enable""",
"""snmp-server host management {S} poll community {C} version 2c
snmp-server enable""",
[("cpmCPUTotal5minRev (walk)", "1.3.6.1.4.1.9.9.109.1.1.1.1.8"), ("cfwConnectionStatValue (walk)", "1.3.6.1.4.1.9.9.147.1.2.2.2.1.5"),
 ("cufwConnGlobalNumActive", "1.3.6.1.4.1.9.9.491.1.1.1.6.0"), ("crasNumSessions (VPN)", "1.3.6.1.4.1.9.9.392.1.3.1.0")],
"Use the management interface name. FTD managed by FMC: configure SNMP in FMC Platform Settings.",
"FMC REST API for FTD policy/compliance; SNMP covers health.")
add("checkpoint", "Check Point Gaia", "Firewall",
"""set snmp agent on
set snmp agent-version v3-Only
add snmp usm user {U} security-level authPriv auth-pass-type SHA1 auth-pass-phrase {A} privacy-pass-type AES-128 privacy-pass-phrase {P}
set snmp agent-interface eth0 on
save config
# restrict source in the Gaia host access / mgmt ACL to {S}""",
"""set snmp agent on
set snmp agent-version any
set snmp community {C} read-only
save config""",
[("fwModuleState", "1.3.6.1.4.1.2620.1.1.1.0"), ("fwNumConn", "1.3.6.1.4.1.2620.1.1.25.3.0"), ("haState", "1.3.6.1.4.1.2620.1.5.6.0"), ("svnVersion", "1.3.6.1.4.1.2620.1.6.4.1.0")],
"", "Management API (mgmt_cli / web API) for policy and object compliance.")
add("sonicwall", "SonicWall SonicOS", "Firewall",
"""# Device > Settings > SNMP: Enable SNMP, add View 'mmit' (OID 1.3.6.1), add User {U}: Auth SHA {A}, Priv AES {P}
# Add Access Group {U}, set Security Level authPriv. Allow SNMP on the management interface only.
# Network > Address Objects: add host {S} and restrict SNMP mgmt via access rule.""",
"""# Device > Settings > SNMP: Get Community = {C}, Host 1 = {S}""",
[("sonicCurrentConnCacheEntries", "1.3.6.1.4.1.8741.1.3.1.2.0"), ("sonicCurrentCPUUtil", "1.3.6.1.4.1.8741.1.3.1.3.0"), ("sonicCurrentRAMUtil", "1.3.6.1.4.1.8741.1.3.1.4.0")])
add("f5", "F5 BIG-IP (LTM/ASM/APM)", "Load balancer",
"""tmsh modify sys snmp allowed-addresses add { {S} }
tmsh modify sys snmp users add { mmit { username {U} auth-protocol sha auth-password {A} privacy-protocol aes privacy-password {P} security-level auth-privacy access ro oid-subset .1 } }
tmsh save sys config""",
"""tmsh modify sys snmp allowed-addresses add { {S} }
tmsh modify sys snmp communities add { mmit { community-name {C} source {S} access ro } }
tmsh save sys config""",
[("sysGlobalHostCpuUsage5m", "1.3.6.1.4.1.3375.2.1.1.2.20.37.0"), ("sysStatClientCurConns", "1.3.6.1.4.1.3375.2.1.1.2.1.8.0"),
 ("ltmVsStatusAvailState (walk)", "1.3.6.1.4.1.3375.2.2.10.13.2.1.2"), ("ltmPoolMbrStatusAvailState (walk)", "1.3.6.1.4.1.3375.2.2.5.6.2.1.6"), ("sysCmFailoverStatusId", "1.3.6.1.4.1.3375.2.1.14.3.1.0")],
"", "iControl REST (Add Device → F5 → API) for VIP/pool inventory, certificate expiry and config backup.")
add("citrixadc", "Citrix / NetScaler ADC", "Load balancer",
"""add snmp view mmit 1 -type include
add snmp group MMIT authPriv -readViewName mmit
add snmp user {U} -group MMIT -authType SHA -authPasswd {A} -privType AES -privPasswd {P}
add snmp manager {S}
save ns config""",
"""add snmp community {C} GET
add snmp manager {S}
save ns config""",
[("resCpuUsage", "1.3.6.1.4.1.5951.4.1.1.41.1.0"), ("vsvrState (walk)", "1.3.6.1.4.1.5951.4.1.3.1.1.5"), ("sslCertificateExpiryDays (walk)", "1.3.6.1.4.1.5951.4.1.1.56.1.1.5")],
"", "NITRO REST API for vServer/cert inventory.")
add("gigamon", "Gigamon GigaVUE-OS", "Visibility",
"""snmp-server user {U} v3 enable
snmp-server user {U} v3 auth sha {A} priv aes-128 {P}
snmp-server host {S} traps version 3 priv {U}
snmp-server enable
write memory""",
"""snmp-server community {C} ro
snmp-server enable
write memory""",
[("gigamonChassisStatus (walk)", "1.3.6.1.4.1.26866.1.1")], "", "GigaVUE-FM REST API is the authoritative inventory.")
add("extrahop", "ExtraHop Reveal(x)", "Visibility", "# SNMP agent is v2c-only on appliances; use the REST API (Add Device → ExtraHop).",
"# Admin UI > Network Settings > SNMP: community {C}, restrict via firewall to {S}", [], "SNMP is limited (health only).", "REST API with API key — preferred.")

# ---------------- Routing / switching / data center fabric ----------------
CISCO_ENV = [("cpmCPUTotal5minRev (walk)", "1.3.6.1.4.1.9.9.109.1.1.1.1.8"), ("ciscoMemoryPoolUsed (walk)", "1.3.6.1.4.1.9.9.48.1.1.1.5"),
             ("ciscoEnvMonTemperatureStatusValue (walk)", "1.3.6.1.4.1.9.9.13.1.3.1.3"), ("cefcFRUPowerOperStatus (walk)", "1.3.6.1.4.1.9.9.117.1.1.2.1.2")]
add("ios", "Cisco IOS / IOS-XE (Catalyst, ISR, ASR)", "Switch/Router",
"""ip access-list standard MMIT-SNMP
 permit host {S}
 deny any log
snmp-server view MMIT iso included
snmp-server group MMIT v3 priv read MMIT access MMIT-SNMP
snmp-server user {U} MMIT v3 auth sha {A} priv aes 128 {P}
end
write memory""",
"""ip access-list standard MMIT-SNMP
 permit host {S}
snmp-server community {C} RO MMIT-SNMP
end
write memory""", CISCO_ENV, "IOS-XE 17.x: 'auth sha-2 256' is also supported. STIG CISC-ND-000xxx requires SNMPv3 with FIPS algorithms.",
"RESTCONF/NETCONF (IOS-XE) or SSH config pull (Scans → compliance) for config compliance.")
add("nxos", "Cisco Nexus NX-OS", "Switch/Router",
"""ip access-list MMIT-SNMP
  permit udp {S}/32 any eq snmp
snmp-server user {U} network-operator auth sha {A} priv aes-128 {P}
snmp-server user {U} use-ipv4acl MMIT-SNMP
copy running-config startup-config""",
"""ip access-list MMIT-SNMP
  permit udp {S}/32 any eq snmp
snmp-server community {C} group network-operator
snmp-server community {C} use-ipv4acl MMIT-SNMP
copy running-config startup-config""", CISCO_ENV, "Configure in VRF management: 'snmp-server community {C} use-vrf management' if polling via mgmt0.",
"NX-API (REST) for interface/vPC state and config pull.")
add("aci", "Cisco ACI (APIC + leaf/spine)", "Fabric",
"""# APIC GUI: Fabric > Fabric Policies > Policies > Pod > SNMP > default
#   Admin State: Enabled; SNMP v3 Users: {U}  Auth SHA {A}  Priv AES-128 {P}
#   Client Group Policies: add client {S} with Management EPG 'default (Out-of-Band)'
# Fabric > Fabric Policies > Pods > Policy Groups > default : SNMP Policy = default
# Out-of-band contract must permit UDP/161 from {S} to the OOB EPG.""",
"""# APIC: Fabric > Fabric Policies > Policies > Pod > SNMP > default
#   Community Policies: {C}; Client Group: {S}; assign to Pod Policy Group""",
[("cpmCPUTotal5minRev (walk)", "1.3.6.1.4.1.9.9.109.1.1.1.1.8")],
"⚠ SNMP on ACI exposes only per-node health/interfaces — not tenants, EPGs, contracts or faults in context.",
"✅ PREFERRED: APIC REST API (Add Device → Cisco ACI / APIC): fabric health, faults, nodes, tenants/EPG inventory, firmware for vuln/STIG. Use a read-only local user in security domain 'all' with role 'read-all'.")
add("arista", "Arista EOS", "Switch/Router",
"""ip access-list standard MMIT-SNMP
   permit host {S}
snmp-server view MMIT iso included
snmp-server group MMIT v3 priv read MMIT
snmp-server user {U} MMIT v3 auth sha {A} priv aes {P}
snmp-server ipv4 access-list MMIT-SNMP
snmp-server vrf MGMT
write memory""",
"""ip access-list standard MMIT-SNMP
   permit host {S}
snmp-server community {C} ro MMIT-SNMP
write memory""",
[("hrProcessorLoad (walk)", "1.3.6.1.2.1.25.3.3.1.2"), ("entSensorValue (walk)", "1.3.6.1.2.1.99.1.1.1.4"), ("aristaBgp4V2PeerState (walk)", "1.3.6.1.4.1.30065.4.1.1.2.1.13")],
"Drop 'snmp-server vrf MGMT' if management is in the default VRF.", "eAPI (JSON-RPC over HTTPS) or CloudVision for config/compliance.")
add("juniper", "Juniper Junos (EX/QFX/MX/SRX)", "Switch/Router",
"""set snmp v3 usm local-engine user {U} authentication-sha authentication-password "{A}"
set snmp v3 usm local-engine user {U} privacy-aes128 privacy-password "{P}"
set snmp v3 vacm security-to-group security-model usm security-name {U} group MMIT
set snmp v3 vacm access group MMIT default-context-prefix security-model usm security-level privacy read-view all
set snmp view all oid .1 include
set firewall family inet filter PROTECT-RE term SNMP from source-address {S}/32
set firewall family inet filter PROTECT-RE term SNMP from protocol udp port snmp
set firewall family inet filter PROTECT-RE term SNMP then accept
commit""",
"""set snmp community {C} authorization read-only clients {S}/32
commit""",
[("jnxOperatingCPU (walk)", "1.3.6.1.4.1.2636.3.1.13.1.8"), ("jnxOperatingBuffer (walk)", "1.3.6.1.4.1.2636.3.1.13.1.11"), ("jnxJsSPUMonitoringCurrentFlowSession (SRX walk)", "1.3.6.1.4.1.2636.3.39.1.12.1.1.1.6")],
"Merge the PROTECT-RE term into your existing loopback filter — do not replace it.", "NETCONF for config compliance (Scans).")
add("arubacx", "HPE Aruba CX (AOS-CX)", "Switch/Router",
"""snmp-server vrf mgmt
snmpv3 user {U} auth sha auth-pass plaintext {A} priv aes priv-pass plaintext {P}
snmpv3 security-level priv
access-list ip MMIT-SNMP
    10 permit udp {S} any eq 161
apply access-list ip MMIT-SNMP control-plane vrf mgmt
write memory""",
"""snmp-server vrf mgmt
snmp-server community {C}
    access-level ro
write memory""",
[("arubaWiredVsfMemberStatus (walk)", "1.3.6.1.4.1.47196.4.1.1.3.15")], "", "AOS-CX REST API for config/firmware.")
add("arubaos", "HPE Aruba OS-Switch (ProCurve)", "Switch/Router",
"""snmpv3 enable
snmpv3 only
snmpv3 user {U} auth sha {A} priv aes {P}
snmpv3 group managerpriv user {U} sec-model ver3
snmp-server restricted-access {S}
write memory""",
"""snmp-server community {C} operator restricted
snmp-server host {S} community {C}
write memory""",
[("hpSwitchCpuStat", "1.3.6.1.4.1.11.2.14.11.5.1.9.6.1.0")])
add("dellos10", "Dell EMC SmartFabric OS10", "Switch/Router",
"""snmp-server view MMIT 1.3.6.1 included
snmp-server group MMIT 3 priv read MMIT
snmp-server user {U} MMIT 3 auth sha {A} priv aes {P}
ip access-list MMIT-SNMP
 permit udp host {S} any eq snmp
snmp-server community-acl MMIT-SNMP
write memory""",
"""snmp-server community {C} ro acl MMIT-SNMP
write memory""", [("hrProcessorLoad (walk)", "1.3.6.1.2.1.25.3.3.1.2")], "", "OS10 RESTCONF.")
add("exos", "Extreme Networks EXOS / Switch Engine", "Switch/Router",
"""configure snmpv3 add user {U} authentication sha {A} privacy aes 128 {P}
configure snmpv3 add group MMIT user {U} sec-model usm
configure snmpv3 add access MMIT sec-model usm sec-level priv read-view defaultAdminView
create access-list MMIT-SNMP " source-address {S}/32 ;" " permit ;"
configure snmp access-profile MMIT-SNMP
disable snmp access snmp-v1v2c
save""",
"""configure snmp add community readonly {C}
configure snmp access-profile MMIT-SNMP
save""", [("extremeCpuMonitorTotalUtilization", "1.3.6.1.4.1.1916.1.32.1.2.0")])
add("voss", "Extreme VOSS / Fabric Engine (VSP)", "Switch/Router",
"""snmp-server user {U} sha {A} aes {P}
snmp-server user {U} group MMIT
snmp-server group MMIT "" usm read-view root
access-policy 10 create
access-policy 10 network {S} 255.255.255.255
access-policy 10 snmpv3 enable
save config""",
"""snmp-server community {C} group readgrp
save config""", [("rcSysCpuUtil", "1.3.6.1.4.1.2272.1.1.20.0")])
add("ruckusicx", "Ruckus / CommScope ICX", "Switch/Router",
"""snmp-server group MMIT v3 priv read all
snmp-server user {U} MMIT v3 encrypted auth sha {A} priv aes {P}
access-list 10 permit host {S}
snmp-client {S}
write memory""",
"""snmp-server community {C} ro 10
write memory""", [("snAgGblCpuUtil1MinAvg", "1.3.6.1.4.1.1991.1.1.2.1.52.0")])
add("cumulus", "NVIDIA Cumulus Linux / SONiC", "Switch/Router",
"""nv set service snmp-server enable on
nv set service snmp-server listening-address all vrf mgmt
nv set service snmp-server username {U} auth-sha {A} encrypt-aes {P}
nv set service snmp-server trap-destination {S} vrf mgmt
nv config apply
# SONiC: config snmp user add {U} Priv RO SHA {A} AES {P}""",
"""nv set service snmp-server readonly-community {C} access {S}
nv config apply""", UCD + HR, "", "NVUE REST API for intent config.")
add("brocadefos", "Broadcom Brocade Fabric OS (FC SAN)", "SAN",
"""snmpconfig --set snmpv3     # interactive: user {U}, Auth SHA {A}, Priv AES128 {P}
snmpconfig --set accessControl   # add {S} read-only
snmpconfig --set seclevel        # 3 = authPriv""",
"""snmpconfig --set snmpv1  # community {C} ro, then accessControl {S}""",
[("swFCPortPhyState (walk)", "1.3.6.1.4.1.1588.2.1.1.1.6.2.1.3"), ("swSensorValue (walk)", "1.3.6.1.4.1.1588.2.1.1.1.1.22.1.4")], "", "SANnav / FOS REST API.")
add("ciscomds", "Cisco MDS (FC SAN)", "SAN",
"""snmp-server user {U} network-operator auth sha {A} priv aes-128 {P}
snmp-server host {S} traps version 3 priv {U}
copy run start""", """snmp-server community {C} group network-operator
copy run start""", CISCO_ENV)
add("wlc9800", "Cisco Catalyst 9800 WLC / AireOS", "Wireless",
"""snmp-server view MMIT iso included
snmp-server group MMIT v3 priv read MMIT access MMIT-SNMP
snmp-server user {U} MMIT v3 auth sha {A} priv aes 128 {P}
ip access-list standard MMIT-SNMP
 permit host {S}
write memory
# AireOS: config snmp v3user create {U} ro hmacsha aescfb128 {A} {P}""",
"""snmp-server community {C} RO MMIT-SNMP""",
[("bsnAPOperationStatus (walk)", "1.3.6.1.4.1.14179.2.2.1.1.6"), ("bsnMobileStationTable count (walk)", "1.3.6.1.4.1.14179.2.1.4.1.1")])
add("arubamc", "HPE Aruba Mobility Controller / Conductor", "Wireless",
"""snmp-server user {U} auth-prot sha {A} priv-prot AES {P}
snmp-server host {S} version 3 {U}
write memory""", """snmp-server community {C}
write memory""", [("wlsxSysXProcessorLoad (walk)", "1.3.6.1.4.1.14823.2.2.1.1.1.9.1.3")], "", "Aruba Central / controller REST API.")
add("infoblox", "Infoblox NIOS (DNS/DHCP/IPAM)", "DDI",
"""# Grid > Grid Properties > SNMP: Enable SNMPv3 queries; add SNMPv3 user {U} (SHA {A}, AES {P})
# Grid > Grid Properties > Security: restrict to {S}""", """# Grid > Grid Properties > SNMP: Enable SNMPv1/v2 queries, community {C}""",
[("ibCPUUsage", "1.3.6.1.4.1.7779.3.1.1.2.1.8.1.1.0"), ("ibNodeServiceStatus (walk)", "1.3.6.1.4.1.7779.3.1.1.2.1.9.1.2")], "", "WAPI REST for IPAM sync.")

# ---------------- Virtualization / HCI ----------------
add("esxi", "VMware ESXi", "Hypervisor",
"""esxcli system snmp set --authentication SHA1 --privacy AES128
esxcli system snmp hash --auth-hash '{A}' --priv-hash '{P}' --raw-secret   # outputs hashes for next line
esxcli system snmp set --users {U}/<auth-hash>/<priv-hash>/priv
esxcli system snmp set --v3targets {S}@161/{U}/priv/trap
esxcli system snmp set --enable true
esxcli network firewall ruleset set --ruleset-id snmp --allowed-all false
esxcli network firewall ruleset allowedip add --ruleset-id snmp --ip-address {S}""",
"""esxcli system snmp set --communities {C} --enable true
esxcli network firewall ruleset set --ruleset-id snmp --allowed-all false
esxcli network firewall ruleset allowedip add --ruleset-id snmp --ip-address {S}""", HR,
"ESXi SNMP shows host CPU/mem/storage only — no VM inventory.", "✅ PREFERRED: vCenter API (Add Device → VMware vCenter) for VM inventory, host health, versions for vuln scans.")
add("vcenter", "VMware vCenter Server (VCSA)", "Hypervisor",
"""# VCSA shell (appliancesh):
snmp.set --authentication SHA1 --privacy AES128
snmp.hash --auth_hash '{A}' --priv_hash '{P}'
snmp.set --users {U}/<auth-hash>/<priv-hash>/priv
snmp.enable""", """snmp.set --communities {C}
snmp.enable""", HR, "", "✅ PREFERRED: vSphere REST API (read-only role) for VMs, clusters, datastores.")
add("proxmox", "Proxmox VE", "Hypervisor", NETSNMP_V3, NETSNMP_V2, UCD + HR,
"⚠ Proxmox has no native SNMP: install net-snmp (snmpd) on each node — it only shows Linux host metrics, not VMs/containers/Ceph.",
"✅ PREFERRED: Proxmox VE API (Add Device → Proxmox, API token user mmit@pve with PVEAuditor role): nodes, VMs, LXC, storage, Ceph, cluster quorum, versions.")
add("hyperv", "Microsoft Hyper-V / Windows Server", "Hypervisor",
"""# SNMP Service is deprecated on Windows Server 2012+ and only supports v1/v2c (no v3).
# ✅ Use WinRM instead (no install on the host):
winrm quickconfig -transport:https
New-LocalUser mmit-ro ; Add-LocalGroupMember 'Hyper-V Administrators','Remote Management Users','Performance Monitor Users' mmit-ro
Set-Item WSMan:\\localhost\\Service\\Auth\\Basic $false
New-NetFirewallRule -DisplayName 'MMIT WinRM' -Direction Inbound -Protocol TCP -LocalPort 5986 -RemoteAddress {S} -Action Allow""",
"""Install-WindowsFeature SNMP-Service,SNMP-WMI-Provider
# Services > SNMP Service > Security: community {C} READ ONLY, accept packets from {S}""", HR,
"⚠ Windows SNMP: v2c only, deprecated — fails STIG (WN19-00-000xxx disallows SNMP).",
"✅ PREFERRED: WinRM (Scans → Credential Vault 'winrm', or the MMIT agent): Get-VM, Get-VMHost, cluster state, hotfixes for vuln/STIG.")
add("nutanix", "Nutanix AHV / Prism", "Hypervisor",
"""# Prism Element > Settings > SNMP: Enable SNMP
#   Users: {U}  Auth SHA {A}  Priv AES {P}
#   Transports: UDP 161; Traps: {S} (SNMPv3, user {U})""", """# Prism: SNMP v2c not supported — use v3.""",
[("clusterVersion", "1.3.6.1.4.1.41263.2.0"), ("clusterStatus", "1.3.6.1.4.1.41263.3.0"), ("hypervisorCpuUsagePercent (walk)", "1.3.6.1.4.1.41263.9.1.6"), ("vmPowerState (walk)", "1.3.6.1.4.1.41263.10.1.5")],
"", "✅ PREFERRED: Prism Central v3/v4 REST API (Add Device → Nutanix) for VM/host inventory, alerts, LCM versions.")
add("xcpng", "XCP-ng / Citrix Hypervisor", "Hypervisor", NETSNMP_V3, NETSNMP_V2, UCD + HR, "dom0 snmpd only.", "XAPI / Xen Orchestra REST API for VM inventory.")
add("kvm", "Linux KVM / RHEL / Ubuntu / Rocky / Alma", "Server OS", NETSNMP_V3, NETSNMP_V2, UCD + HR, "",
"MMIT agent or SSH (Scans) gives packages for CVE/OVAL and OpenSCAP STIG/CIS — SNMP is for availability only.")
add("windows", "Windows Server 2019/2022/2025", "Server OS", V["hyperv"]["v3"], V["hyperv"]["v2"], HR, V["hyperv"]["notes"], "MMIT Windows agent or WinRM (Scans).")
# ---------------- Storage ----------------
add("ontap", "NetApp ONTAP", "Storage",
"""security login create -user-or-group-name {U} -application snmp -authentication-method usm -role readonly -remote-switch-ipaddress {S}
#   (prompts) authentication protocol: sha, password {A}; privacy protocol: aes128, password {P}
system snmp traphost add -peer-address {S} -usm-username {U}""",
"""system snmp community add -type ro -community-name {C}""",
[("productVersion", "1.3.6.1.4.1.789.1.1.2.0"), ("cpuBusyTimePerCent", "1.3.6.1.4.1.789.1.2.1.3.0"), ("aggrPercentUsedCapacity? df (walk)", "1.3.6.1.4.1.789.1.5.4.1.30"), ("diskFailedCount", "1.3.6.1.4.1.789.1.6.4.7.0")],
"", "✅ ONTAP REST API (/api/storage/volumes, cluster health, versions) is richer.")
add("powerstore", "Dell PowerStore / Unity XT", "Storage", "# PowerStore: SNMP is traps-only — polling not supported.\n# Settings > Networking > SNMP: add manager {S} v3 user {U} SHA/AES.",
"# Unity: Settings > Alerts > SNMP: add destination {S}", [], "⚠ No SNMP polling.", "✅ PREFERRED: PowerStore/Unity REST API for capacity, health, firmware.")
add("pure", "Pure Storage FlashArray", "Storage",
"""purearray setattr --snmp-v3 ...  # GUI: Settings > System > SNMP > Edit local agent
# Local agent: v3, user {U}, Auth SHA {A}, Priv AES {P}; add manager {S}""", """# Settings > System > SNMP: v2c community {C}""",
[("pureArrayCapacity", "1.3.6.1.4.1.40482.4.5.0")], "", "✅ Purity REST API 2.x.")
add("powerscale", "Dell PowerScale / Isilon OneFS", "Storage",
"""isi snmp settings modify --service=true --snmp-v3-access=true --snmp-v3-read-only-user={U} --snmp-v3-auth-protocol=SHA --snmp-v3-password={A} --snmp-v3-priv-protocol=AES --snmp-v3-priv-password={P} --snmp-v1-v2c-access=false""",
"""isi snmp settings modify --service=true --read-only-community={C}""", [("clusterHealth", "1.3.6.1.4.1.12124.1.1.2.0"), ("ifsPercentFree", "1.3.6.1.4.1.12124.1.3.4.0")], "", "OneFS PAPI REST.")
add("hpe3par", "HPE Primera / Alletra / 3PAR", "Storage", "createsnmpuser {U}  # prompts auth SHA {A}, priv AES {P}\naddsnmpmgr -version 3 -snmpuser {U} {S}",
"setsnmppw -r {C}", [], "", "WSAPI REST.")
# ---------------- Server hardware (BMC) ----------------
add("idrac", "Dell iDRAC 9 / 10", "Server BMC",
"""racadm set iDRAC.SNMP.AgentEnable 1
racadm set iDRAC.SNMP.SNMPProtocol 1          # 1 = v3 only
racadm set iDRAC.Users.16.UserName {U}
racadm set iDRAC.Users.16.Password {A}
racadm set iDRAC.Users.16.SNMPv3Enable 1
racadm set iDRAC.Users.16.SNMPv3AuthenticationType 1   # SHA
racadm set iDRAC.Users.16.SNMPv3PrivacyType 2          # AES
racadm set iDRAC.IPBlocking.RangeEnable 1 ; racadm set iDRAC.IPBlocking.RangeAddr {S}""",
"""racadm set iDRAC.SNMP.AgentCommunity {C}
racadm set iDRAC.SNMP.AgentEnable 1""",
[("globalSystemStatus", "1.3.6.1.4.1.674.10892.5.2.1.0"), ("systemServiceTag", "1.3.6.1.4.1.674.10892.5.1.3.2.0"), ("physicalDiskState (walk)", "1.3.6.1.4.1.674.10892.5.5.1.20.130.4.1.4")],
"iDRAC v3 password is the user's login password (used for both auth and priv).", "Redfish API for firmware inventory (vuln) and hardware logs.")
add("ilo", "HPE iLO 5 / 6", "Server BMC",
"""# iLO > Management > SNMP Settings: SNMP Access Enabled; Agentless Management
# SNMPv3 Users: {U}  Auth SHA {A}  Privacy AES {P}
# Read Community: (leave blank); SNMP Alert Destinations: {S}""", """# iLO > Management > SNMP: Read Community {C}; Alert destination {S}""",
[("cpqHeMibCondition", "1.3.6.1.4.1.232.6.1.3.0"), ("cpqSiSysSerialNum", "1.3.6.1.4.1.232.2.2.2.1.0")], "", "Redfish API (firmware, health).")
add("cimc", "Cisco UCS (CIMC / UCS Manager / Intersight)", "Server BMC",
"""scope snmp ; set enabled yes ; create snmp-user {U} ; set auth sha ; set password {A} ; set priv-password {P} ; set aes-128 yes ; commit-buffer""",
"""scope snmp ; set community {C} ; set enabled yes ; commit-buffer""", [("cucsComputeRackUnitOperState (walk)", "1.3.6.1.4.1.9.9.719.1.9.35.1.42")], "", "Intersight / UCSM XML API.")
add("xcc", "Lenovo XClarity Controller", "Server BMC", "# XCC > Network > SNMP: enable SNMPv3 agent; user account {U} with SHA/AES ({A}/{P}); access IP {S}",
"# XCC: SNMPv1 community {C} restricted to {S}", [], "", "Redfish.")
add("supermicro", "Supermicro IPMI / BMC", "Server BMC", "# BMC > Configuration > SNMP: v3, user {U} SHA {A} AES {P}", "# BMC > SNMP: v2 community {C}", [], "", "Redfish.")
# ---------------- Power / environmental ----------------
add("apc", "APC / Schneider UPS & PDU (NMC)", "Power",
"""# NMC web/CLI:
snmpv3 -S enable
snmpv3 -u1 {U} -a {A} -c {P} -ap SHA -pp AES
snmpv3 -n1 {S} -u1 {U} -e1 enable -a1 read
snmp -S disable   # turn off v1""", """snmp -c1 {C} -a1 read -n1 {S}""",
[("upsBasicBatteryStatus", "1.3.6.1.4.1.318.1.1.1.2.1.1.0"), ("upsAdvBatteryCapacity", "1.3.6.1.4.1.318.1.1.1.2.2.1.0"), ("upsAdvBatteryRunTimeRemaining", "1.3.6.1.4.1.318.1.1.1.2.2.3.0"),
 ("rPDULoadStatusLoad (walk)", "1.3.6.1.4.1.318.1.1.12.2.3.1.1.2")])
add("eaton", "Eaton UPS / ePDU (Network-M2)", "Power", "# Settings > SNMP: v3 enabled, user {U} SHA {A} AES {P}, Read only; Trap receiver {S}",
"# Settings > SNMP: v1/v2c community {C} read-only", [("upsBatCapacity (RFC1628)", "1.3.6.1.2.1.33.1.2.4.0"), ("upsEstimatedMinutesRemaining", "1.3.6.1.2.1.33.1.2.3.0")])
add("vertiv", "Vertiv Liebert / Geist / Avocent", "Power", "# Web UI > Communications > SNMP: SNMPv3 user {U} authPriv SHA/AES; access restricted to {S}",
"# SNMPv1/v2c access: community {C} host {S}", [("upsBatCapacity (RFC1628)", "1.3.6.1.2.1.33.1.2.4.0")])
add("raritan", "Raritan / ServerTech PDU", "Power", "# Device Settings > Network Services > SNMP: enable v3; user {U} SHA {A} AES {P}",
"# SNMP v1/v2c: read community {C}", [("pduName (Raritan)", "1.3.6.1.4.1.13742.6.3.2.2.1.13.1")])
# ---------------- Security appliances / misc ----------------
add("ise", "Cisco ISE", "Security", "snmp-server user {U} v3 sha {A} aes-128 {P}\nsnmp-server host {S} version 3 {U}", "snmp-server community {C} ro", [], "", "ISE ERS/MnT REST API.")
add("bluecoat", "Symantec/Broadcom Edge SWG (ProxySG)", "Security", "#(config snmp) enable ; #(config snmp) create user {U} ; edit user {U} > authentication mode sha {A} ; privacy mode aes {P}",
"#(config snmp) add read-community {C}", [], "", "Management REST API.")
add("splunk", "Splunk / syslog servers (Linux)", "Server OS", NETSNMP_V3, NETSNMP_V2, UCD + HR)

CATS = []
for v in V.values():
    if v["cat"] not in CATS: CATS.append(v["cat"])

def render_cfg(key, server, user="mmit", community="<community>", version="3"):
    """Always emit the SNMPv3 snippet. v2c device configs are no longer offered."""
    v = V[key]; t = v["v3"]
    return t.replace("{S}", server).replace("{U}", user or "mmit").replace("{C}", "<community-not-used>").replace("{A}", "<auth-passphrase>").replace("{P}", "<priv-passphrase>")

async def probe(ip, cfg, oids, timeout=3, port=161):
    """GET scalar OIDs and first rows of walked columns. Returns [(name, oid, value|error)]."""
    from pysnmp.hlapi.v3arch.asyncio import get_cmd, next_cmd, SnmpEngine, UdpTransportTarget, ContextData, ObjectType, ObjectIdentity
    from .agents import snmp_auth_obj
    eng = SnmpEngine(); tgt = await UdpTransportTarget.create((ip, port), timeout=timeout, retries=1); au = snmp_auth_obj(cfg); out = []
    for name, oid in oids:
        try:
            if "(walk)" in name:
                e, s, _, b = await next_cmd(eng, au, tgt, ContextData(), ObjectType(ObjectIdentity(oid)))
                val = str(b[0][1]) if not (e or s) and b and str(b[0][0]).startswith(oid) else f"— {e or (s.prettyPrint() if s else 'not supported')}"
            else:
                e, s, _, b = await get_cmd(eng, au, tgt, ContextData(), ObjectType(ObjectIdentity(oid)))
                val = f"— {e or s.prettyPrint()}" if e or s else str(b[0][1])
                if "NoSuch" in val: val = "— not supported"
        except Exception as ex: val = f"— {type(ex).__name__}: {str(ex)[:80]}"
        out.append((name, oid, val[:200]))
        if name == "sysDescr" and val.startswith("—"): break   # unreachable / bad creds: stop early
    return out
