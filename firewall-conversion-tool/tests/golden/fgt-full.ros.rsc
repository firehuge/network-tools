# Firewall Conversion Tool: fortigate -> MikroTik RouterOS 7. Review rules with FCT-REVIEW comments (disabled) before use.
/system identity set name=FCT_SYNTH_BRANCH
/system clock set time-zone-name=America/Chicago
/ip dns set servers=192.0.2.53,198.51.100.53
/system ntp client set enabled=yes
/system ntp client servers add address=192.0.2.123
/system ntp client servers add address=198.51.100.123
/ip address add address=192.0.2.250/24 interface=ether2
/ip address add address=203.0.113.2/29 interface=ether3
/ip dhcp-client add interface=ether4 add-default-route=yes disabled=no
/ip address add address=198.51.100.77/24 interface=ether4
/interface ethernet set [ find default-name=ether5 ] comment="LAN core"
/ip address add address=10.20.0.1/24 interface=ether5
/ip address add address=10.20.1.1/24 interface=ether5
/interface set [ find name=ether9 ] disabled=yes
/interface bonding add name=bond1 mode=802.3ad slaves=ether7,ether8
/ip address add address=10.40.0.1/24 interface=bond1
/interface vlan add name=ether6.10 interface=ether6 vlan-id=10
/ip address add address=10.30.10.1/24 interface=ether6.10
/interface vlan add name=ether6.20 interface=ether6 vlan-id=20
/interface vlan set [ find name=ether6.20 ] mtu=1400
/ip address add address=10.30.20.1/24 interface=ether6.20
/interface bridge add name=lo0 comment="loopback lo-bgp"
/ip address add address=10.255.0.1/32 interface=lo0
/interface bonding add name=bond2 mode=802.3ad slaves=ether-unmapped
/interface list add name=LAN
/interface list add name=GUEST
/interface list add name=wan1 comment="interface wan1"
/interface list add name=wan2 comment="interface wan2"
/interface list add name=to-hq comment="interface to-hq"
/interface list add name=lag1 comment="interface lag1"
/interface list add name=Branch_Office_2 comment="interface Branch Office 2"
/interface list member add list=LAN interface=ether5
/interface list member add list=LAN interface=ether6.10
/interface list member add list=GUEST interface=ether6.20
/interface list member add list=wan1 interface=ether3
/interface list member add list=wan2 interface=ether4
/interface list member add list=lag1 interface=bond1
/ip firewall address-list add list=all address=0.0.0.0/0
/ip firewall address-list add list=LAN_NET address=10.20.0.0/24
/ip firewall address-list add list=VLAN10_NET address=10.30.10.0/24
/ip firewall address-list add list=HQ_NET address=172.16.0.0/16
/ip firewall address-list add list=WEB01 address=10.20.0.10/32
/ip firewall address-list add list=DNS_GOOGLE_STYLE address=dns.example.net
/ip firewall address-list add list=PRINTERS address=10.20.0.200-10.20.0.220
/ip firewall address-list add list=Server_Farm__old_ address=10.20.5.0/24
/ip firewall address-list add list=BRANCH2_A address=10.70.1.0/24
/ip firewall address-list add list=BRANCH2_RANGE address=10.70.2.0-10.70.3.255
/ip firewall address-list add list=VIP_WEB address=203.0.113.3/32
/ip firewall address-list add list=VIP_MAIL address=203.0.113.4/32
/ip firewall address-list add list=VIP_TWO_WANS address=100.64.0.50/32
/ip firewall address-list add list=VIP_ORPHAN address=100.64.0.60/32
/ip firewall address-list add list=POOL_OUT address=203.0.113.5-203.0.113.6
/ip firewall address-list add list=INSIDE_NETS address=10.20.0.0/24
/ip firewall address-list add list=INSIDE_NETS address=10.30.10.0/24
/ip firewall address-list add list=ALL_INSIDE address=10.20.0.0/24
/ip firewall address-list add list=ALL_INSIDE address=10.30.10.0/24
/ip firewall address-list add list=ALL_INSIDE address=10.20.0.200-10.20.0.220
/ip firewall address-list add list=LAN_EXCEPT_WEB address=10.20.0.0/29
/ip firewall address-list add list=LAN_EXCEPT_WEB address=10.20.0.8/31
/ip firewall address-list add list=LAN_EXCEPT_WEB address=10.20.0.11/32
/ip firewall address-list add list=LAN_EXCEPT_WEB address=10.20.0.12/30
/ip firewall address-list add list=LAN_EXCEPT_WEB address=10.20.0.16/28
/ip firewall address-list add list=LAN_EXCEPT_WEB address=10.20.0.32/27
/ip firewall address-list add list=LAN_EXCEPT_WEB address=10.20.0.64/26
/ip firewall address-list add list=LAN_EXCEPT_WEB address=10.20.0.128/25
/ip firewall address-list add list=BRANCH2_NETS address=10.70.1.0/24
/ip firewall address-list add list=BRANCH2_NETS address=10.70.2.0-10.70.3.255
/ip firewall address-list add list=10.20.0.10 address=10.20.0.10/32
/ip firewall address-list add list=10.20.0.30 address=10.20.0.30/32
/ip firewall address-list add list=10.20.0.25 address=10.20.0.25/32
/ip route add dst-address=0.0.0.0/0 gateway=203.0.113.1 distance=10
/ip route add dst-address=10.99.0.0/16 blackhole distance=254
/ip route add dst-address=10.98.0.0/16 gateway=10.20.0.254 distance=10 disabled=yes
/ip route add dst-address=172.16.0.0/16 gateway=203.0.113.9 distance=10
/ip firewall filter add chain=forward action=accept connection-state=established,related,untracked comment="FCT stateful"
/ip firewall filter add chain=forward action=drop connection-state=invalid comment="FCT invalid"
/ip firewall filter add chain=forward action=accept in-interface-list=LAN out-interface-list=wan1 src-address-list=INSIDE_NETS protocol=tcp dst-port=80,443,53 log=yes log-prefix=LAN-to-Internet comment=LAN-to-Internet
/ip firewall filter add chain=forward action=accept in-interface-list=LAN out-interface-list=wan1 src-address-list=INSIDE_NETS protocol=udp dst-port=53 log=yes log-prefix=LAN-to-Internet comment=LAN-to-Internet
/ip firewall filter add chain=forward action=accept in-interface-list=wan1 out-interface-list=LAN dst-address-list=10.20.0.10 protocol=tcp dst-port=8443 comment=Web-publish
/ip firewall filter add chain=forward action=accept in-interface-list=GUEST out-interface-list=wan1 protocol=tcp dst-port=80,443 time=08:00:00-17:00:00,mon,tue,wed,thu,fri comment=Guest-out-pool
/ip firewall filter add chain=forward action=accept in-interface-list=GUEST out-interface-list=wan1 protocol=icmp icmp-options=8 time=08:00:00-17:00:00,mon,tue,wed,thu,fri comment=Guest-out-pool
/ip firewall filter add chain=forward action=accept in-interface-list=GUEST out-interface-list=wan2 protocol=tcp dst-port=80,443 time=08:00:00-17:00:00,mon,tue,wed,thu,fri comment=Guest-out-pool
/ip firewall filter add chain=forward action=accept in-interface-list=GUEST out-interface-list=wan2 protocol=icmp icmp-options=8 time=08:00:00-17:00:00,mon,tue,wed,thu,fri comment=Guest-out-pool
/ip firewall filter add chain=forward action=drop in-interface-list=wan1 out-interface-list=LAN log=yes log-prefix=Block-CN disabled=yes comment="Block-CN FCT-REVIEW: geo address BLOCK_CN"
/ip firewall filter add chain=forward action=accept in-interface-list=to-hq out-interface-list=LAN src-address-list=HQ_NET dst-address-list=INSIDE_NETS comment=HQ-VPN-in
/ip firewall filter add chain=forward action=accept in-interface-list=LAN out-interface-list=wan1 src-address-list=LAN_NET protocol=tcp dst-port=443 disabled=yes comment="Users-only FCT-REVIEW: user match SSO_Staff"
/ip firewall filter add chain=forward action=accept in-interface-list=LAN out-interface-list=wan1 src-address-list=LAN_NET disabled=yes comment="App-control FCT-REVIEW: App-ID 15832,16354"
/ip firewall filter add chain=forward action=accept in-interface-list=LAN out-interface-list=wan1 src-address-list=Server_Farm__old_ protocol=tcp dst-port=8080-8081 src-port=1024-65535 disabled=yes comment=Old-disabled
/ip firewall filter add chain=forward action=drop in-interface-list=LAN out-interface-list=wan1 src-address-list=!WEB01 dst-address-list=DNS_GOOGLE_STYLE protocol=tcp dst-port=53 disabled=yes comment="Negated FCT-REVIEW: schedule maint-window not convertible"
/ip firewall filter add chain=forward action=drop in-interface-list=LAN out-interface-list=wan1 src-address-list=!WEB01 dst-address-list=DNS_GOOGLE_STYLE protocol=udp dst-port=53 disabled=yes comment="Negated FCT-REVIEW: schedule maint-window not convertible"
/ip firewall filter add chain=forward action=accept in-interface-list=LAN out-interface-list=wan1 src-address-list=LAN_EXCEPT_WEB protocol=50 comment=Excluded-group
/ip firewall filter add chain=forward action=accept in-interface-list=LAN out-interface-list=wan1 src-address-list=LAN_EXCEPT_WEB protocol=253 comment=Excluded-group
/ip firewall filter add chain=forward action=accept in-interface-list=LAN out-interface-list=wan1 protocol=tcp dst-port=80 disabled=yes comment="Svc-negate FCT-REVIEW: negated service"
/ip firewall filter add chain=forward action=accept in-interface-list=lag1 out-interface-list=wan1 protocol=tcp dst-port=443 comment=LAG-to-wan
/ip firewall filter add chain=forward action=accept in-interface-list=lag1 out-interface-list=wan1 protocol=icmp icmp-options=8 comment=LAG-to-wan
/ip firewall filter add chain=forward action=accept in-interface-list=wan1 out-interface-list=LAN dst-address-list=10.20.0.30 protocol=tcp dst-port=443 comment=Two-WANs-to-App
/ip firewall filter add chain=forward action=accept in-interface-list=wan2 out-interface-list=LAN dst-address-list=10.20.0.30 protocol=tcp dst-port=443 comment=Two-WANs-to-App
/ip firewall filter add chain=forward action=accept in-interface-list=LAN out-interface-list=wan1 src-address-list=INSIDE_NETS protocol=tcp dst-port=443 disabled=yes comment="No-CN-egress FCT-REVIEW: geo address BLOCK_CN"
/ip firewall filter add chain=forward action=accept in-interface-list=LAN out-interface-list=Branch_Office_2 src-address-list=INSIDE_NETS dst-address-list=BRANCH2_NETS comment=LAN-to-Branch2-NAT
/ip firewall filter add chain=forward action=drop comment="FCT default deny"
/ip firewall nat add chain=dstnat action=dst-nat dst-address=203.0.113.3 in-interface-list=wan1 protocol=tcp dst-port=443 to-addresses=10.20.0.10 to-ports=8443 comment=VIP_WEB
/ip firewall nat add chain=dstnat action=dst-nat dst-address=203.0.113.4 in-interface-list=wan1 to-addresses=10.20.0.25 comment=VIP_MAIL
/ip firewall nat add chain=srcnat action=src-nat to-addresses=203.0.113.4 out-interface-list=wan1 src-address-list=10.20.0.25 comment=VIP_MAIL-snat
/ip firewall nat add chain=dstnat action=dst-nat dst-address=100.64.0.50 to-addresses=10.20.0.30 comment=VIP_TWO_WANS
/ip firewall nat add chain=dstnat action=dst-nat dst-address=100.64.0.60 in-interface-list=wan1 to-addresses=10.20.0.31 comment=VIP_ORPHAN
/ip firewall nat add chain=srcnat action=masquerade out-interface=ether3 src-address-list=INSIDE_NETS dst-address-list=all comment=LAN-to-Internet-nat
/ip firewall nat add chain=srcnat action=src-nat to-addresses=203.0.113.5-203.0.113.6 src-address-list=all dst-address-list=all comment=Guest-out-pool-nat
/ip firewall nat add chain=srcnat action=masquerade out-interface=ether3 src-address-list=all dst-address-list=all comment=LAG-to-wan-nat
/ip firewall nat add chain=srcnat action=masquerade out-interface=ether3 src-address-list=INSIDE_NETS disabled=yes comment="No-CN-egress-nat FCT-REVIEW: geo address BLOCK_CN"
/ip firewall nat add chain=srcnat action=masquerade out-interface-list=Branch_Office_2 src-address-list=INSIDE_NETS dst-address-list=BRANCH2_NETS comment=LAN-to-Branch2-NAT-nat
/system logging action add name=fct-192.0.2.514 target=remote remote=192.0.2.514 remote-port=514
/system logging add action=fct-192.0.2.514 topics=firewall
/system logging add action=fct-192.0.2.514 topics=info
