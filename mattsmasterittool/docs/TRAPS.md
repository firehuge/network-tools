# SNMP trap receiver (B-71, beta)

MMIT can listen for SNMPv3 traps and informs and turn them into alerts. It is **off by default**.

Traps are messages a device sends by itself when something happens. MMIT already polls devices (default every 60 seconds); traps add the instant notifications, and a matching "recovered" trap closes the alert on its own.

## Turn it on

| Setting | Default | Meaning |
|---|---|---|
| `ITOPS_TRAPS=1` | off | Starts the listener. Needs the Phase 4 scheduler (`ITOPS_P4=1`, the default). |
| `ITOPS_TRAP_PORT` | 162 | UDP port to listen on. |
| `ITOPS_TRAP_FALLBACK_PORT` | 1162 | Used only when the first bind is refused for lack of privilege (the normal case for the non-root `mmit` user). The page and the log say which port is active. An occupied port is an error, not a fallback. |
| `ITOPS_TRAP_BIND` | 0.0.0.0 | IPv4 address to bind. |
| `ITOPS_TRAP_RATE_PER_MIN` | 300 | Traps accepted per device per minute (also applies to the HTTP relay, per device). |
| `ITOPS_TRAP_UNKNOWN_PER_MIN` | 30 | Datagrams looked at per unknown sender address per minute. |
| `ITOPS_TRAP_UNKNOWN_TOTAL_PER_MIN` | 300 | Same, across all unknown senders together. |
| `ITOPS_TRAP_RETENTION_DAYS` | 30 | How long the trap log is kept (also capped at 200,000 rows). |

**The web app never runs as root.** Pick one way to let devices use the standard port 162:

1. **Redirect (simplest).** Leave MMIT on 1162 and redirect on the host:
   `iptables -t nat -A PREROUTING -p udp --dport 162 -j REDIRECT --to-ports 1162` (or the nftables equivalent), and open 1162/udp in the host firewall (`ufw allow 1162/udp`). Or point the devices straight at 1162.
2. **Capability, no root.** The shipped unit already allows `CAP_NET_BIND_SERVICE` in its bounding set. Add a drop-in (`systemctl edit mmit`):
   ```
   [Service]
   AmbientCapabilities=CAP_NET_BIND_SERVICE
   Environment=ITOPS_TRAPS=1
   Environment=ITOPS_TRAP_PORT=162
   ```
   then `systemctl restart mmit`. Do not use `setcap` on a virtualenv's python (it is a symlink and the capability is lost on upgrade).

Run one MMIT process per database. Each uvicorn worker would try to bind the port.

## What MMIT accepts

* **SNMPv3 only.** The listener uses the SNMPv3 users MMIT already holds for polling (the device's own SNMPv3 settings, or its tenant vault profile). There is no second credential store. The device must send with the **same user name and keys** MMIT polls it with.
* **Authentication is required.** noAuthNoPriv is never accepted. A device that MMIT holds as authPriv must send with privacy; a downgrade is refused.
* **MMIT matches the sender to a device by source IP address** (the device's IP in MMIT must be the address the trap comes from: set the device's trap source interface). If the address does not match, bind the device's SNMP engine ID on the SNMP traps page (Network, Server or ISSO staff). MMIT also remembers the engine ID of every device it has heard from at its known address, so a later address change or NAT still maps.
* **Informs** are acknowledged. MMIT keeps a persistent engine ID (setting `snmp_trap_engine_id`) so devices do not rediscover it after a restart.
* **Unknown senders** (source address is not a device and no bound engine ID) are dropped before any cryptography runs. They are counted per sender and reason (a global administrator sees the list on the SNMP traps page, last 7 days), never stored as traps, and rate limited so a flood cannot fill the database or the CPU.
* **SNMPv1 / v2c are refused.** A global administrator can opt a **site** in (Monitoring > SNMP traps > Allow old SNMPv1/v2c traps): the Site field of the device must be listed, a trap community is required, and an explicit confirmation is required. The opt-in is audited and raises its own alert, `TRAP_V2C_ENABLED` ("SNMPv1/v2c trap intake is switched on for site X"), once a day for as long as it stays on. v2c traps are labelled in the log. v2c polling stays disabled.

Messages that are not valid SNMP, wrong user names, bad keys, unknown engine IDs and everything above are simply not logged as traps. The reasons are visible as counters.

## What becomes an alert

| Type | Alert kind | Raised by | Cleared by |
|---|---|---|---|
| Link up/down | `TRAP_LINK_DOWN` | linkDown (per interface) | linkUp for the same interface |
| Reboot | `TRAP_REBOOT` | coldStart, warmStart, net-snmp start/restart | stays open until someone resolves it; repeats within 10 minutes are counted |
| Authentication failure | `TRAP_AUTH_FAILURE` | authenticationFailure | stays open; repeats within 1 hour are counted |
| HA failover | `TRAP_HA_FAILOVER` | failover / state-change traps; "member down" and "monitor down" traps | member up / monitor up (where the vendor sends one); one-shot failovers stay open and repeats within 5 minutes are counted |
| IPsec tunnel | `TRAP_IPSEC_DOWN` | tunnel down / stop traps (per tunnel name) | the matching tunnel up / start trap. Junos sends no "up" trap, so its alert is closed by hand or the IPsec poller |
| Power / PSU / UPS | `TRAP_POWER` | PSU failure, UPS on battery, UPS alarms | PSU OK, UPS alarm removed |

De-duplication: while an alert is open for the same device and the same item (interface, tunnel, power unit), more "problem" traps only increase a counter. A "recovered" trap resolves the alert and a new problem raises a new alert. A state that stayed open for 7 days without a repeat is treated as closed. Every trap, including repeats, is in the log. Alerts belong to the device's customer, so tenant visibility, routing and notification rules are the same as for every other alert.

**Unknown notification OIDs are stored as info events** ("Logged only") and never raise an alert. Every OID below was checked against the vendor's published MIB (source MIB named in the log page catalogue).

## HTTP relay

`POST /api/snmp/ingest` with the device's agent token still takes a metrics body (`{"cpu": 12}`) exactly as before. A body that also (or only) has a `trap` object goes through the same alert pipeline, for a collector that already receives traps elsewhere (snmptrapd, a NAT'd site):

```
curl -H "X-Agent-Token: <TOKEN>" -H "Content-Type: application/json" \
  -d '{"trap": {"trap_oid": "1.3.6.1.6.3.1.1.5.3", "varbinds": [["1.3.6.1.2.1.2.2.1.1.5", 5], ["1.3.6.1.2.1.2.2.1.2.5", "ge-0/0/5"]]}}' \
  https://mmit.example/api/snmp/ingest
```

## Where to look

Monitoring > **SNMP traps** (also a tab on the Alerts and Monitoring pages): the last 200 traps with what happened, the type and the result ("Alert raised", "Repeat, already alerted", "Alert cleared", "Logged only"); filter by device, type and result. The same page lists bound engine IDs and (global administrator) refused traffic and the v1/v2c opt-in. Everyone sees only their own customers' devices.

**Traps from devices not in Assets (last 24 hours).** The same page shows how many traps MMIT ignored because the sender is not a device in Assets, with one row per sender address: how many traps were ignored and when that sender was last seen (the 20 busiest senders). While the count is above zero the page says "Traps from N devices that aren't in Assets are being ignored. Add them in Assets to start receiving them." with a link to Assets. Each row has an **Add as asset** button for people who can add assets; it opens the add-asset form with the address filled in and changes nothing until the form is saved. The list is shown to the platform administrator and to staff who can see every customer, not to users limited to some customers. Counts are kept per sender and day (no packets are stored), unknown senders are rate limited (`ITOPS_TRAP_UNKNOWN_PER_MIN`, `ITOPS_TRAP_UNKNOWN_TOTAL_PER_MIN`), senders beyond the counter's limit are added up as "Other senders", and the counts are removed by the trap log retention setting (`ITOPS_TRAP_RETENTION_DAYS`). A sender counts for the last 24 hours when it was last seen within that time; its count is the total for the day or days it was seen.

A device that **is** in Assets but has no SNMPv3 login saved is listed separately under "Traps from devices in Assets with no SNMP login saved (last 24 hours)", with the line "Traps from N devices in Assets are being ignored because no SNMP login is saved for them." Each row has an **Add SNMPv3 login** button for people who can add assets; it opens the SNMPv3 section of that asset's page. The same visibility and retention rules apply.

## Recognised notifications

| Type | Vendor | Notification | MIB | Effect | OID |
|---|---|---|---|---|---|
| Link up/down | standard | linkDown | IF-MIB | raises | 1.3.6.1.6.3.1.1.5.3 |
| Link up/down | standard | linkUp | IF-MIB | clears | 1.3.6.1.6.3.1.1.5.4 |
| Reboot | net-snmp | nsNotifyRestart | NET-SNMP-AGENT-MIB | one-shot | 1.3.6.1.4.1.8072.4.0.3 |
| Reboot | net-snmp | nsNotifyStart | NET-SNMP-AGENT-MIB | one-shot | 1.3.6.1.4.1.8072.4.0.1 |
| Reboot | standard | coldStart | SNMPv2-MIB | one-shot | 1.3.6.1.6.3.1.1.5.1 |
| Reboot | standard | warmStart | SNMPv2-MIB | one-shot | 1.3.6.1.6.3.1.1.5.2 |
| Authentication failure | standard | authenticationFailure | SNMPv2-MIB | one-shot | 1.3.6.1.6.3.1.1.5.5 |
| HA failover | Cisco | cHsrpStateChange | CISCO-HSRP-MIB | one-shot | 1.3.6.1.4.1.9.9.106.2.0.1 |
| HA failover | Fortinet | fgTrapHaHBFail | FORTINET-FORTIGATE-MIB | one-shot | 1.3.6.1.4.1.12356.101.2.0.403 |
| HA failover | Fortinet | fgTrapHaMemberDown | FORTINET-FORTIGATE-MIB | raises | 1.3.6.1.4.1.12356.101.2.0.404 |
| HA failover | Fortinet | fgTrapHaMemberUp | FORTINET-FORTIGATE-MIB | clears | 1.3.6.1.4.1.12356.101.2.0.405 |
| HA failover | Fortinet | fgTrapHaStateChange | FORTINET-FORTIGATE-MIB | one-shot | 1.3.6.1.4.1.12356.101.2.0.402 |
| HA failover | Fortinet | fgTrapHaSwitch | FORTINET-FORTIGATE-MIB | one-shot | 1.3.6.1.4.1.12356.101.2.0.401 |
| HA failover | Junos | jnxJsChassisClusterSwitchover | JUNIPER-CHASSIS-CLUSTER-MIB | one-shot | 1.3.6.1.4.1.2636.3.39.1.14.1.0.1 |
| HA failover | PAN-OS | panHAConnectChangeTrap | PAN-TRAPS | one-shot | 1.3.6.1.4.1.25461.2.1.3.2.0.807 |
| HA failover | PAN-OS | panHALinkMonitorDownTrap | PAN-TRAPS | raises | 1.3.6.1.4.1.25461.2.1.3.2.0.809 |
| HA failover | PAN-OS | panHALinkMonitorUpTrap | PAN-TRAPS | clears | 1.3.6.1.4.1.25461.2.1.3.2.0.812 |
| HA failover | PAN-OS | panHAPathMonitorDownTrap | PAN-TRAPS | raises | 1.3.6.1.4.1.25461.2.1.3.2.0.808 |
| HA failover | PAN-OS | panHAPathMonitorUpTrap | PAN-TRAPS | clears | 1.3.6.1.4.1.25461.2.1.3.2.0.811 |
| HA failover | PAN-OS | panHAPeerSplitBrainTrap | PAN-TRAPS | one-shot | 1.3.6.1.4.1.25461.2.1.3.2.0.827 |
| HA failover | PAN-OS | panHAPreemptTrap | PAN-TRAPS | one-shot | 1.3.6.1.4.1.25461.2.1.3.2.0.800 |
| HA failover | PAN-OS | panHASplitBrainTrap | PAN-TRAPS | one-shot | 1.3.6.1.4.1.25461.2.1.3.2.0.828 |
| HA failover | PAN-OS | panHAStateChangeTrap | PAN-TRAPS | one-shot | 1.3.6.1.4.1.25461.2.1.3.2.0.801 |
| HA failover | standard | vrrpTrapNewMaster | VRRP-MIB | one-shot | 1.3.6.1.2.1.68.0.1 |
| HA failover | standard | vrrpv3NewMaster | VRRPV3-MIB | one-shot | 1.3.6.1.2.1.207.0.1 |
| IPsec tunnel | Cisco | cikeTunnelStart | CISCO-IPSEC-FLOW-MONITOR-MIB | clears | 1.3.6.1.4.1.9.9.171.2.0.1 |
| IPsec tunnel | Cisco | cikeTunnelStop | CISCO-IPSEC-FLOW-MONITOR-MIB | raises | 1.3.6.1.4.1.9.9.171.2.0.2 |
| IPsec tunnel | Cisco | cipSecTunnelStart | CISCO-IPSEC-FLOW-MONITOR-MIB | clears | 1.3.6.1.4.1.9.9.171.2.0.7 |
| IPsec tunnel | Cisco | cipSecTunnelStop | CISCO-IPSEC-FLOW-MONITOR-MIB | raises | 1.3.6.1.4.1.9.9.171.2.0.8 |
| IPsec tunnel | Fortinet | fgTrapVpnTunDown | FORTINET-FORTIGATE-MIB | raises | 1.3.6.1.4.1.12356.101.2.0.302 |
| IPsec tunnel | Fortinet | fgTrapVpnTunUp | FORTINET-FORTIGATE-MIB | clears | 1.3.6.1.4.1.12356.101.2.0.301 |
| IPsec tunnel | Junos | jnxIkePeerDown | JUNIPER-IPSEC-FLOW-MON-MIB | raises | 1.3.6.1.4.1.2636.3.52.1.0.0.1 |
| IPsec tunnel | Junos | jnxIkePeerIPSecTunnelDown | JUNIPER-IPSEC-FLOW-MON-MIB | raises | 1.3.6.1.4.1.2636.3.52.1.0.0.2 |
| IPsec tunnel | PAN-OS | panVPNTunnelStatusDownTrap | PAN-TRAPS | raises | 1.3.6.1.4.1.25461.2.1.3.2.0.1747 |
| IPsec tunnel | PAN-OS | panVPNTunnelStatusUpTrap | PAN-TRAPS | clears | 1.3.6.1.4.1.25461.2.1.3.2.0.1746 |
| Power / UPS | Cisco | cefcPowerStatusChange | CISCO-ENTITY-FRU-CONTROL-MIB | raises | 1.3.6.1.4.1.9.9.117.2.0.2 |
| Power / UPS | Cisco | ciscoEnvMonRedundantSupplyNotification | CISCO-ENVMON-MIB | raises | 1.3.6.1.4.1.9.9.13.3.0.5 |
| Power / UPS | Cisco | ciscoEnvMonSuppStatusChangeNotif | CISCO-ENVMON-MIB | raises | 1.3.6.1.4.1.9.9.13.3.0.9 |
| Power / UPS | Junos | jnxPowerSupplyFailure | JUNIPER-MIB | raises | 1.3.6.1.4.1.2636.4.1.1 |
| Power / UPS | Junos | jnxPowerSupplyOK | JUNIPER-MIB | clears | 1.3.6.1.4.1.2636.4.2.1 |
| Power / UPS | standard | upsTrapAlarmEntryAdded | UPS-MIB | raises | 1.3.6.1.2.1.33.2.3 |
| Power / UPS | standard | upsTrapAlarmEntryRemoved | UPS-MIB | clears | 1.3.6.1.2.1.33.2.4 |
| Power / UPS | standard | upsTrapOnBattery | UPS-MIB | raises | 1.3.6.1.2.1.33.2.1 |


UPS alarms (RFC 1628 `upsTrapAlarmEntryAdded` / `upsTrapAlarmEntryRemoved`, OIDs 1.3.6.1.2.1.33.2.3 and .4) are matched on the alarm description (battery bad, on battery, low battery, depleted, input bad, output bad, charger failed, fan, fuse, general fault, communications lost). v1-style forms (enterprise.0.N) of the catalogued OIDs are accepted too. Standard linkUp/linkDown/coldStart/warmStart/authenticationFailure are sent by every vendor's agent, so they cover link, reboot and authentication on all platforms. net-snmp's DISMAN-EVENT threshold traps (mteTrigger*) are site-defined and are logged only.

## Setting up devices

Common to every device: use the SNMPv3 user and keys that are in MMIT for that device (Assets > the device > SNMP), send from the interface whose address is the device's IP in MMIT, and point traps at MMIT's address on UDP 162 (or 1162 if you did not redirect). `192.0.2.10` below stands for MMIT. Passphrases are placeholders, never paste real ones into tickets or chat. These snippets follow each vendor's documented syntax; check them with the device's own help (`?`) before committing, as releases differ.

### FortiGate (FortiOS)

```
config system snmp user
    edit "<SNMP_USER>"
        set security-level auth-priv
        set auth-proto sha256
        set auth-pwd <AUTH_PASSPHRASE>
        set priv-proto aes
        set priv-pwd <PRIV_PASSPHRASE>
        set trap-status enable
        set trap-rport 162                  # 1162 if MMIT listens on the high port
        set notify-hosts 192.0.2.10
        set source-ip <FORTIGATE_MGMT_IP>   # must be the device IP stored in MMIT
        set events cpu-high mem-low log-full intf-ip vpn-tun-up vpn-tun-down ha-switch ha-hb-failure ha-member-up ha-member-down
    next
end
```

linkUp/linkDown, coldStart and authenticationFailure are sent by the agent without an event switch.

### Palo Alto (PA-440 and other PAN-OS)

GUI (traps come from log forwarding):
1. Device > Server Profiles > SNMP Trap > Add. Version **V3**. Add a server: name, SNMP Manager `192.0.2.10`, User `<SNMP_USER>`, Authentication password `<AUTH_PASSPHRASE>`, Privacy password `<PRIV_PASSPHRASE>` (SHA and AES. If the profile asks for an engine ID, leave it empty or use the one the firewall shows; MMIT learns a sender's engine ID from its first authenticated trap, or you can bind it by hand on the SNMP traps page).
2. Device > Log Settings > System: add a match list entry (filter: All Logs, or at least severity informational and above), enable **SNMP Trap** and pick the profile. Repeat for Config if wanted. HA, VPN tunnel and hardware events are System log events.
3. Set the management or service route for SNMP traps so the source address is the IP stored in MMIT (Device > Setup > Services > Service Route Configuration).

CLI hierarchy for the same objects: `set shared log-settings snmp-trap <profile> version v3 server <name> manager 192.0.2.10 user <SNMP_USER> authpwd <AUTH_PASSPHRASE> privpwd <PRIV_PASSPHRASE>` then `set shared log-settings system match-list <name> send-snmptrap <profile>` (complete the option names with `?`; this is the least certain snippet). PAN-OS needs no FIPS mode change for traps. Panorama-managed firewalls: push the same objects from a template.

### Juniper SRX / vSRX (Junos)

```
set snmp v3 usm local-engine user <SNMP_USER> authentication-sha256 authentication-password "<AUTH_PASSPHRASE>"
set snmp v3 usm local-engine user <SNMP_USER> privacy-aes128 privacy-password "<PRIV_PASSPHRASE>"
set snmp v3 vacm security-to-group security-model usm security-name <SNMP_USER> group MMIT-TRAPS
set snmp v3 vacm access group MMIT-TRAPS default-context-prefix security-model usm security-level privacy notify-view ALL
set snmp view ALL oid .1 include
set snmp v3 target-parameters MMIT-TP parameters message-processing-model v3 security-model usm security-level privacy security-name <SNMP_USER>
set snmp v3 target-parameters MMIT-TP notify-filter ALL-TRAPS
set snmp v3 target-address MMIT-TA address 192.0.2.10 port 162 tag-list MMIT-TAG target-parameters MMIT-TP
set snmp v3 notify MMIT-N type trap tag MMIT-TAG
set snmp trap-options source-address <SRX_MGMT_IP>
```

(Use `type inform` for acknowledged informs. If your release lacks `notify-filter`, drop that line.) Chassis cluster and IPsec traps follow the SNMP trap groups the platform enables by default; Junos sends an IPsec down trap but no up trap.

### pfSense

The built-in agent (bsnmpd) can only send v1/v2c traps, so install the **net-snmp** package (System > Package Manager; package 0.1.6 checked). Its Traps tab has SNMPv3 trap hosts, but its user list offers only SHA-1 for authentication, so for SHA-256 put the trap session in Services > SNMP (net-snmp) > Advanced > custom options:

```
trapsess -v 3 -u <SNMP_USER> -l authPriv -a SHA-256 -A <AUTH_PASSPHRASE> -x AES -X <PRIV_PASSPHRASE> 192.0.2.10:162
```

and on the Traps tab set "authentication failure traps" on and link up/down notifications to yes. The agent only needs to listen on 127.0.0.1 to send traps.

**Check the package's default user.** Installing the package creates a user `manager` with read/write access and **no authentication** (`rwuser -s usm "manager" noauth`), used for the agent's internal queries. If the agent listens on any interface other than loopback, anyone who can reach it can read and write. Change that user to read-only with privacy required (Users tab) before you enable the service.

A test trap from the pfSense shell: `snmptrap -v 3 -u <SNMP_USER> -l authPriv -a SHA-256 -A ... -x AES -X ... 192.0.2.10:162 '' 1.3.6.1.6.3.1.1.5.3 1.3.6.1.2.1.2.2.1.1.999 i 999 1.3.6.1.2.1.2.2.1.2.999 s test-if` (linkDown for a made-up interface 999), then the same with `.5.4` (linkUp) to clear it. pfSense's IPsec (strongSwan) has no SNMP trap; tunnel status keeps coming from MMIT's IPsec poller, and an interface-level linkDown covers routed-IPsec (VTI) tunnels.

### Cisco IOS-XE (including a C8000V)

```
snmp-server group MMIT-TRAPS v3 priv
snmp-server user <SNMP_USER> MMIT-TRAPS v3 auth sha256 <AUTH_PASSPHRASE> priv aes 128 <PRIV_PASSPHRASE>
snmp-server host 192.0.2.10 version 3 priv <SNMP_USER>
snmp-server source-interface traps <INTERFACE_WITH_THE_MMIT_IP>
snmp-server enable traps snmp authentication linkdown linkup coldstart warmstart
snmp-server enable traps ike tunnel start stop
snmp-server enable traps ipsec tunnel start stop
snmp-server enable traps envmon
snmp-server enable traps hsrp
snmp-server enable traps vrrp
```

Older trains accept `auth sha` only (SHA-1); MMIT accepts it unless FIPS-strict mode is on, which refuses SHA-1. Use `informs` instead of the default `traps` on the `snmp-server host` line for acknowledged delivery. A virtual router has no PSU or fan, so envmon sends nothing there. The command set does not touch local users, AAA or files.

## Test traps without touching interfaces

* Junos: `request snmp spoof-trap linkDown variable-bindings "ifIndex[999] = 999, ifAdminStatus[999] = 2, ifOperStatus[999] = 2, ifDescr[999] = test-if"`, then `linkUp` with status 1. `request snmp spoof-trap authenticationFailure` works too.
* FortiOS: `diagnose test application snmpd 4` sends a test trap (logged as an info event, no alert).
* IOS-XE: an SNMPv3 request with a bad digest makes the router send authenticationFailure (a wrong v2c community did not, with no community configured).
* PAN-OS: system-log events (a commit, IKE rekeys) are forwarded as traps once the match list is in place; they are info events unless catalogued.
  IKE/IPsec events are the exception: `ipsec-key-delete` and `*-p2-delete` are held for 60 seconds per device and tunnel/gateway, and raise the
  IPsec tunnel alert only if no `ipsec-key-install`, `ikev2-nego-child-succ` or tunnel-up (.1746) follows for that tunnel, so a normal rekey
  creates no alert. A negotiation failure (`nego`...`fail`) raises at once; install and child-succ clear an open alert. PAN-OS names the tunnel in
  `ikev2-send-p2-delete` but the gateway in the other events, so deletes of the same SA (same SPI, or within 10 seconds when an SPI is missing)
  are paired.

Seen on lab devices: an unlicensed vSRX sends a license trap (1.3.6.1.4.1.2636.3.63.1.0.3) every 60 seconds for each unlicensed feature in use. They are logged as info events; expect about 2,900 rows a day per such device.

## Limits

* IPv4 only. One listener per MMIT process.
* The OIDs are from the vendors' published MIBs and the receiver is tested with crafted SNMPv3 traps; it has not been exercised against live devices yet.
* No traps from devices MMIT does not hold SNMPv3 credentials for. Add the SNMPv3 profile first.
* Trap-driven alerts are separate from the polled DEVICE_DOWN, DEVICE_WARN and IPSEC_TUNNEL_DOWN alerts. A tunnel that is down can have both a polled and a trap alert.
