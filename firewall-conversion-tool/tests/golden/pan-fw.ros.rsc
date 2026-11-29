# Firewall Conversion Tool: panos -> MikroTik RouterOS 7. Review rules with FCT-REVIEW comments (disabled) before use.
/system identity set name=SYNTH-PA-01
/system clock set time-zone-name=America/Chicago
/ip dns set servers=192.0.2.53,198.51.100.53
/system ntp client set enabled=yes
/system ntp client servers add address=192.0.2.123
/interface ethernet set [ find default-name=ether2 ] comment="internet uplink"
/ip address add address=203.0.113.2/29 interface=ether2
/ip address add address=10.10.1.1/24 interface=ether3
/interface vlan add name=ether3.20 interface=ether3 vlan-id=20 comment=voice
/ip address add address=10.10.20.1/24 interface=ether3.20
/ip address add address=172.16.5.1/24 interface=ether4
/interface ethernet set [ find default-name=ether5 ] comment="backup ISP"
/ip dhcp-client add interface=ether5 add-default-route=yes disabled=no
/interface bonding add name=bond1 mode=802.3ad slaves=ether6,ether7
/ip address add address=10.10.30.1/24 interface=bond1
/interface bridge add name=lo0 comment="loopback loopback.1"
/ip address add address=10.255.255.1/32 interface=lo0
/interface list add name=untrust
/interface list add name=trust
/interface list add name=dmz
/interface list add name=vpn
/interface list member add list=untrust interface=ether2
/interface list member add list=untrust interface=ether5
/interface list member add list=trust interface=ether3
/interface list member add list=trust interface=ether3.20
/interface list member add list=trust interface=bond1
/interface list member add list=trust interface=lo0
/interface list member add list=dmz interface=ether4
/ip firewall address-list add list=SH_DNS1 address=192.0.2.53/32
/ip firewall address-list add list=H_WEB address=172.16.5.10/32
/ip firewall address-list add list=H_WEB_PUB address=203.0.113.3/32
/ip firewall address-list add list=H_MAIL address=172.16.5.25/32
/ip firewall address-list add list=H_MAIL_PUB address=203.0.113.4/32
/ip firewall address-list add list=N_TRUST address=10.10.1.0/24
/ip firewall address-list add list=N_VOICE address=10.10.20.0/24
/ip firewall address-list add list=N_BRANCH address=10.200.0.0/16
/ip firewall address-list add list=R_DHCP address=10.10.1.100-10.10.1.199
/ip firewall address-list add list=F_UPDATES address=updates.example.com
/ip firewall address-list add list=POOL_OUT address=203.0.113.5-203.0.113.6
/ip firewall address-list add list=G_INSIDE address=10.10.1.0/24
/ip firewall address-list add list=G_INSIDE address=10.10.20.0/24
/ip firewall address-list add list=G_SERVERS address=172.16.5.10/32
/ip firewall address-list add list=G_SERVERS address=172.16.5.25/32
/ip firewall address-list add list=branch-vpn-src address=10.10.1.0/24
/ip firewall address-list add list=branch-vpn-src address=10.200.0.0/16
/ip firewall address-list add list=branch-vpn-dst address=10.200.0.0/16
/ip firewall address-list add list=branch-vpn-dst address=10.10.1.0/24
/ip route add dst-address=0.0.0.0/0 gateway=203.0.113.1 distance=10
/ip route add dst-address=10.99.0.0/16 blackhole distance=200
/ip firewall filter add chain=forward action=accept connection-state=established,related,untracked comment="FCT stateful"
/ip firewall filter add chain=forward action=drop connection-state=invalid comment="FCT invalid"
/ip firewall filter add chain=forward action=accept in-interface-list=trust out-interface-list=untrust src-address-list=G_INSIDE log=yes log-prefix=inside-to-internet comment=inside-to-internet
/ip firewall filter add chain=forward action=accept in-interface-list=untrust out-interface-list=dmz dst-address-list=H_WEB protocol=tcp dst-port=443,8443,80,8080 log=yes log-prefix=web-in comment=web-in
/ip firewall filter add chain=forward action=accept in-interface-list=untrust out-interface-list=dmz dst-address-list=H_MAIL protocol=tcp dst-port=25 log=yes log-prefix=mail-in comment=mail-in
/ip firewall filter add chain=forward action=accept in-interface-list=trust out-interface-list=untrust src-address-list=N_TRUST log=yes log-prefix=apps-out disabled=yes comment="apps-out FCT-REVIEW: App-ID ssl,web-browsing with application-default (no port equivalent here); schedule BUSINESS not convertible"
/ip firewall filter add chain=forward action=accept in-interface-list=trust out-interface-list=vpn src-address-list=branch-vpn-src dst-address-list=branch-vpn-dst log=yes log-prefix=branch-vpn comment=branch-vpn
/ip firewall filter add chain=forward action=accept in-interface-list=trust out-interface-list=trust src-address-list=branch-vpn-src dst-address-list=branch-vpn-dst log=yes log-prefix=branch-vpn comment=branch-vpn
/ip firewall filter add chain=forward action=accept in-interface-list=vpn out-interface-list=vpn src-address-list=branch-vpn-src dst-address-list=branch-vpn-dst log=yes log-prefix=branch-vpn comment=branch-vpn
/ip firewall filter add chain=forward action=accept in-interface-list=vpn out-interface-list=trust src-address-list=branch-vpn-src dst-address-list=branch-vpn-dst log=yes log-prefix=branch-vpn comment=branch-vpn
/ip firewall filter add chain=forward action=drop log=yes log-prefix=no-quarantine disabled=yes comment="no-quarantine FCT-REVIEW: dynamic group DG_QUARANTINE"
/ip firewall filter add chain=forward action=reject reject-with=icmp-admin-prohibited in-interface-list=dmz out-interface-list=untrust src-address-list=!G_SERVERS log=yes log-prefix=not-servers comment=not-servers
/ip firewall filter add chain=forward action=accept in-interface-list=trust out-interface-list=dmz dst-address-list=G_SERVERS log=yes log-prefix=admins-ssh disabled=yes comment="admins-ssh FCT-REVIEW: user match example\\netadmins; App-ID ssh with application-default (no port equivalent here)"
/ip firewall filter add chain=forward action=accept in-interface-list=trust out-interface-list=dmz src-address-list=R_DHCP dst-address-list=H_WEB protocol=tcp dst-port=8000-8010,9000 log=yes log-prefix=old-rule disabled=yes comment=old-rule
/ip firewall filter add chain=forward action=accept in-interface-list=dmz out-interface-list=trust src-address-list=G_SERVERS dst-address-list=SH_DNS1 protocol=udp dst-port=514 src-port=1024-65535 log=yes log-prefix=syslog-out disabled=yes comment="syslog-out FCT-REVIEW: schedule MAINT-2027 not convertible"
/ip firewall filter add chain=forward action=drop comment="FCT default deny"
/ip firewall nat add chain=dstnat action=dst-nat dst-address=203.0.113.3 in-interface-list=untrust protocol=tcp dst-port=8443 to-addresses=172.16.5.10 to-ports=443 comment=web-dnat
/ip firewall nat add chain=srcnat action=netmap src-address=172.16.5.25 to-addresses=203.0.113.4 out-interface-list=untrust comment=mail-static
/ip firewall nat add chain=dstnat action=netmap dst-address=203.0.113.4 to-addresses=172.16.5.25 comment=mail-static
/ip firewall nat add chain=srcnat action=src-nat to-addresses=203.0.113.5-203.0.113.6 out-interface-list=untrust src-address-list=N_VOICE comment=voice-pool
/ip firewall nat add chain=srcnat action=masquerade out-interface=ether2 src-address-list=G_INSIDE comment=inside-pat
/system logging action add name=fct-192.0.2.10 target=remote remote=192.0.2.10 remote-port=514
/system logging add action=fct-192.0.2.10 topics=firewall
/system logging add action=fct-192.0.2.10 topics=info
