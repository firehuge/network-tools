# MMIT Juniper vSRX live coverage: plan and handoff (2026-12-15, ~1:25 AM CST)

Status: handed off to the "Lab - Firewall" bot. No MMIT code written yet. Branch `juniper-live` (private firehuge/mattsmasterittool) holds only docs/juniper-live-plan.md (scrubbed copy of this plan, no lab IPs).

## Lab state

Lab details (addresses, objects, undo steps) are kept in the private lab log, not in git.

## Survey (MMIT main before Junos support)
- Juniper today is generic SSH/SNMP only: agentless.py ("juniper" SSH/NETCONF read-only label, version parse "Junos:"), netcfg.py (config backup via SSH `show configuration | display set`, juniper method ["ssh"] only), netpatch.py (junos detection + runbook only, no automated upgrade), snmplib/agents (SNMPv3 Junos snippet), main_p2 (commit confirmed 5 snippet), cisimport/compliance_data (cis_junos reference only, RT-1 NTP), lifecycle (EoL data).
- No Juniper in: ipsec.check_side (status supports paloalto API, fortinet API, vyos/mikrotik/pfsense/cisco SSH, ftd Unknown), harden.py (FIXES only paloalto + fortinet), certauto push adapters (panos, fortigate, f5, ftd, iis, mikrotik, pfsense, vyos, cisco_iosxe, sshcli, simulated - no junos), topo.API_VENDORS/SSH_VENDORS.
- Tunnel-down alerting: monv2.ipsec_poll -> ipsec.check_side -> ipsecgen.overall -> alerts.fire(IPSEC_TUNNEL_DOWN/UP). So adding a "juniper" branch in check_side (SSH `show security ike security-associations` + `show security ipsec security-associations`, or NETCONF get-ike-security-associations-information / get-security-associations-information) + a parser in ipsecgen automatically feeds Up/Down/Unknown + alerts.
- Separate repos cloned in separate private repos for the next worker to grep (FCT already has Juniper SRX v0.6.0 from 2026-11-29; ITM generates Juniper SRX simulated).

## Next steps (for the next worker)
1. Fix FGT tunnel (above). Optionally add vSRX static routes in LAB-VR to peer loopbacks for richer traffic tests.
2. On branch juniper-live: ipsecgen.parse_junos_sa + ipsec.check_side "juniper"; topo SSH_VENDORS juniper; netcfg juniper NETCONF method (get-configuration format=set/xml) with SSH fallback; harden.py JUNOS checks (public best practice: root-login deny, ssh protocol v2/ciphers, login retry-options, NTP auth, syslog, banner, idle-timeout, web-management http off, SNMP v3 only); certauto adapter "junos" (request security pki local-certificate load via scp/NETCONF), firmware check vs admin target (dry-run only, eval VM); About supported-devices (alphabetical).
3. Live tests from a throwaway MMIT on Rocky 9/10 (own data dir, custom port), incl. tunnel-down test (deactivate security ipsec vpn PA440-VPN; commit confirmed; confirm alert; rollback 1; commit).
4. Tests, docs, testing-matrix "Juniper vSRX 23.2R2 (eval): live-tested <date>".
