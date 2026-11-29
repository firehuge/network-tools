# Firewall Conversion Tool: pfsense -> MikroTik RouterOS 7. Review rules with FCT-REVIEW comments (disabled) before use.
/system identity set name=fct-pfsense-synthetic
/ip dns set servers=10.60.1.53
/system ntp client set enabled=yes
/system ntp client servers add address=10.60.1.53
/system clock set time-zone-name=America/Chicago
/interface ethernet set [ find default-name=ether2 ] comment=WAN
/ip address add address=198.51.100.34/29 interface=ether2
/ip address add address=198.51.100.35/29 interface=ether2
/interface ethernet set [ find default-name=ether3 ] comment=LAN
/ip address add address=10.60.1.1/24 interface=ether3
/interface ethernet set [ find default-name=ether4 ] comment=DMZ
/ip address add address=172.16.60.1/24 interface=ether4
/interface vlan add name=ether3.30 interface=ether3 vlan-id=30 comment=GUEST
/ip address add address=10.60.30.1/24 interface=ether3.30
/interface list add name=WAN comment="pfSense interface WAN"
/interface list add name=LAN comment="pfSense interface LAN"
/interface list add name=DMZ comment="pfSense interface DMZ"
/interface list add name=GUEST comment="pfSense interface GUEST"
/interface list add name=BRANCH_VTI comment="pfSense interface BRANCH_VTI"
/interface list member add list=WAN interface=ether2
/interface list member add list=LAN interface=ether3
/interface list member add list=DMZ interface=ether4
/interface list member add list=GUEST interface=ether3.30
/ip firewall address-list add list=N-10.60.1.0_24 address=10.60.1.0/24
/ip firewall address-list add list=N-10.60.30.0_24 address=10.60.30.0/24
/ip firewall address-list add list=H-172.16.60.10 address=172.16.60.10/32
/ip firewall address-list add list=H-172.16.60.11 address=172.16.60.11/32
/ip firewall address-list add list=R-10.60.1.20-10.60.1.29 address=10.60.1.20-10.60.1.29
/ip firewall address-list add list=updates.example.com address=updates.example.com
/ip firewall address-list add list=N-10.80.0.0_16 address=10.80.0.0/16
/ip firewall address-list add list=N-172.16.60.0_24 address=172.16.60.0/24
/ip firewall address-list add list=H-198.51.100.35 address=198.51.100.35/32
/ip firewall address-list add list=H-198.51.100.34 address=198.51.100.34/32
/ip firewall address-list add list=N-192.0.2.0_24 address=192.0.2.0/24
/ip firewall address-list add list=H-10.60.1.1 address=10.60.1.1/32
/ip firewall address-list add list=H-10.60.1.53 address=10.60.1.53/32
/ip firewall address-list add list=LAN_NETS address=10.60.1.0/24
/ip firewall address-list add list=LAN_NETS address=10.60.30.0/24
/ip firewall address-list add list=WEB_SERVERS address=172.16.60.10/32
/ip firewall address-list add list=WEB_SERVERS address=172.16.60.11/32
/ip firewall address-list add list=PRINTERS address=10.60.1.20-10.60.1.29
/ip firewall address-list add list=UPDATE_HOSTS address=updates.example.com
/ip firewall address-list add list=BRANCH_NETS address=10.80.0.0/16
/ip firewall address-list add list=ALL_INTERNAL address=10.60.1.0/24
/ip firewall address-list add list=ALL_INTERNAL address=10.60.30.0/24
/ip firewall address-list add list=ALL_INTERNAL address=172.16.60.0/24
/ip route add dst-address=0.0.0.0/0 gateway=198.51.100.33 distance=1 comment="default gateway"
/ip route add dst-address=10.70.0.0/16 gateway=10.60.1.254 distance=1 comment=core
/ip route add dst-address=10.99.0.0/16 blackhole distance=1 comment=sinkhole
/ip firewall filter add chain=forward action=accept connection-state=established,related,untracked comment="FCT stateful"
/ip firewall filter add chain=forward action=drop connection-state=invalid comment="FCT invalid"
/ip firewall filter add chain=forward action=accept in-interface-list=LAN src-address-list=N-10.60.1.0_24 comment=Default-allow-LAN-to-any-rule
/ip firewall filter add chain=forward action=drop in-interface-list=LAN out-interface-list=WAN dst-address-list=N-192.0.2.0_24 comment=block-bad-nets
/ip firewall filter add chain=forward action=accept in-interface-list=LAN out-interface-list=LAN dst-address-list=H-10.60.1.1 protocol=tcp dst-port=8443 comment=anti-lockout
/ip firewall filter add chain=forward action=accept in-interface-list=LAN out-interface-list=DMZ src-address-list=LAN_NETS dst-address-list=N-172.16.60.0_24 protocol=tcp dst-port=22 comment=lan-to-dmz-ssh
/ip firewall filter add chain=forward action=accept in-interface-list=WAN out-interface-list=DMZ dst-address-list=H-172.16.60.10 protocol=tcp dst-port=443 comment=NAT-web-in
/ip firewall filter add chain=forward action=accept in-interface-list=WAN out-interface-list=DMZ dst-address-list=WEB_SERVERS protocol=tcp dst-port=80 comment=web-alt-in
/ip firewall filter add chain=forward action=accept in-interface-list=DMZ src-address-list=N-172.16.60.0_24 dst-address-list=UPDATE_HOSTS protocol=tcp dst-port=443 comment=dmz-updates
/ip firewall filter add chain=forward action=accept in-interface-list=DMZ protocol=icmp icmp-options=8 comment=dmz-ping
/ip firewall filter add chain=forward action=reject reject-with=icmp-admin-prohibited in-interface-list=DMZ out-interface-list=LAN dst-address-list=PRINTERS comment=no-printers-from-dmz
/ip firewall filter add chain=forward action=accept in-interface-list=GUEST src-address-list=N-10.60.30.0_24 dst-address-list=!ALL_INTERNAL protocol=tcp dst-port=80,443,8000-8080 comment=guest-web
/ip firewall filter add chain=forward action=accept in-interface-list=GUEST out-interface-list=LAN dst-address-list=H-10.60.1.53 protocol=udp dst-port=53 comment=guest-dns
/ip firewall filter add chain=forward action=accept in-interface-list=BRANCH_VTI out-interface-list=LAN src-address-list=BRANCH_NETS dst-address-list=LAN_NETS comment=branch-to-lan
/ip firewall filter add chain=forward action=accept in-interface-list=BRANCH_VTI out-interface-list=GUEST src-address-list=BRANCH_NETS dst-address-list=LAN_NETS comment=branch-to-lan
/ip firewall filter add chain=forward action=accept in-interface-list=LAN out-interface-list=BRANCH_VTI dst-address-list=BRANCH_NETS protocol=47 comment=gre-to-branch
/ip firewall filter add chain=forward action=accept in-interface-list=LAN protocol=tcp dst-port=3389 disabled=yes comment=old-rule
/ip firewall filter add chain=forward action=accept in-interface-list=LAN disabled=yes comment=work-hours-only
/ip firewall filter add chain=forward action=drop comment="FCT default deny"
/ip firewall nat add chain=dstnat action=dst-nat dst-address=198.51.100.35 in-interface-list=WAN protocol=tcp dst-port=443 to-addresses=172.16.60.10 to-ports=443 comment=web-dnat
/ip firewall nat add chain=dstnat action=dst-nat dst-address=198.51.100.34 in-interface-list=WAN protocol=tcp dst-port=8080 to-addresses=172.16.60.11 to-ports=80 comment=web-alt-dnat
/ip firewall nat add chain=srcnat action=src-nat to-addresses=198.51.100.35 out-interface=ether2 src-address-list=N-172.16.60.0_24 comment=dmz-snat
/ip firewall nat add chain=srcnat action=masquerade out-interface=ether2 src-address-list=N-10.60.1.0_24 comment=auto-LAN-WAN
/ip firewall nat add chain=srcnat action=masquerade out-interface=ether2 src-address-list=N-172.16.60.0_24 comment=auto-DMZ-WAN
/ip firewall nat add chain=srcnat action=masquerade out-interface=ether2 src-address-list=N-10.60.30.0_24 comment=auto-GUEST-WAN
/system logging action add name=fct-10.60.1.60 target=remote remote=10.60.1.60 remote-port=514
/system logging add action=fct-10.60.1.60 topics=firewall
/system logging add action=fct-10.60.1.60 topics=info
