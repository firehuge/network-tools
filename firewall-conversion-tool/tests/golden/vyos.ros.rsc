# Firewall Conversion Tool: vyos -> MikroTik RouterOS 7. Review rules with FCT-REVIEW comments (disabled) before use.
/system identity set name=fct-vyos-synthetic
/ip dns set servers=10.50.1.53
/system ntp client set enabled=yes
/system ntp client servers add address=10.50.1.53
/system clock set time-zone-name=America/Chicago
/interface ethernet set [ find default-name=ether2 ] comment=uplink
/ip address add address=198.51.100.18/29 interface=ether2
/ip address add address=198.51.100.19/29 interface=ether2
/interface ethernet set [ find default-name=ether3 ] comment=lan
/ip address add address=10.50.1.1/24 interface=ether3
/interface vlan add name=ether3.30 interface=ether3 vlan-id=30 comment=guest
/ip address add address=10.50.30.1/24 interface=ether3.30
/ip address add address=172.16.50.1/24 interface=ether4
/interface set [ find name=ether5 ] disabled=yes
/interface bridge add name=lo0 comment="loopback lo"
/ip address add address=10.255.50.1/32 interface=lo0
/interface list add name=LAN comment="VyOS zone LAN"
/interface list add name=WAN comment="VyOS zone WAN"
/interface list add name=DMZ comment="VyOS zone DMZ"
/interface list add name=VPN comment="VyOS zone VPN"
/interface list member add list=LAN interface=ether3
/interface list member add list=LAN interface=ether3.30
/interface list member add list=WAN interface=ether2
/interface list member add list=DMZ interface=ether4
/ip firewall address-list add list=H-172.16.50.10 address=172.16.50.10/32
/ip firewall address-list add list=H-172.16.50.11 address=172.16.50.11/32
/ip firewall address-list add list=R-10.50.1.20-10.50.1.29 address=10.50.1.20-10.50.1.29
/ip firewall address-list add list=N-10.50.1.0_24 address=10.50.1.0/24
/ip firewall address-list add list=N-10.50.30.0_24 address=10.50.30.0/24
/ip firewall address-list add list=N-172.16.50.0_24 address=172.16.50.0/24
/ip firewall address-list add list=N-10.80.0.0_16 address=10.80.0.0/16
/ip firewall address-list add list=updates.example.com address=updates.example.com
/ip firewall address-list add list=N-192.0.2.0_24 address=192.0.2.0/24
/ip firewall address-list add list=H-198.51.100.19 address=198.51.100.19/32
/ip firewall address-list add list=H-198.51.100.18 address=198.51.100.18/32
/ip firewall address-list add list=WEB-SERVERS address=172.16.50.10/32
/ip firewall address-list add list=WEB-SERVERS address=172.16.50.11/32
/ip firewall address-list add list=PRINTERS address=10.50.1.20-10.50.1.29
/ip firewall address-list add list=LAN-NETS address=10.50.1.0/24
/ip firewall address-list add list=LAN-NETS address=10.50.30.0/24
/ip firewall address-list add list=ALL-INTERNAL address=172.16.50.0/24
/ip firewall address-list add list=ALL-INTERNAL address=10.50.1.0/24
/ip firewall address-list add list=ALL-INTERNAL address=10.50.30.0/24
/ip firewall address-list add list=BRANCH-NETS address=10.80.0.0/16
/ip firewall address-list add list=UPDATE-HOSTS address=updates.example.com
/ip route add dst-address=0.0.0.0/0 gateway=198.51.100.17 distance=1
/ip route add dst-address=10.60.0.0/16 gateway=10.50.1.254 distance=5
/ip route add dst-address=10.99.0.0/16 blackhole distance=1
/ip firewall filter add chain=forward action=accept connection-state=established,related,untracked comment="FCT stateful"
/ip firewall filter add chain=forward action=drop connection-state=invalid comment="FCT invalid"
/ip firewall filter add chain=forward action=accept in-interface-list=VPN out-interface-list=LAN src-address-list=BRANCH-NETS comment=VPN-LAN-10
/ip firewall filter add chain=forward action=accept in-interface-list=LAN out-interface-list=WAN src-address-list=LAN-NETS comment=LAN-WAN-10
/ip firewall filter add chain=forward action=accept in-interface-list=LAN out-interface-list=WAN src-address-list=N-10.50.30.0_24 protocol=tcp dst-port=80,443,8000-8080 comment=LAN-WAN-GUEST-10
/ip firewall filter add chain=forward action=drop in-interface-list=LAN out-interface-list=WAN src-address-list=N-10.50.30.0_24 comment=LAN-WAN-GUEST-20
/ip firewall filter add chain=forward action=drop in-interface-list=LAN out-interface-list=WAN dst-address-list=N-192.0.2.0_24 comment=LAN-WAN-30
/ip firewall filter add chain=forward action=accept in-interface-list=DMZ out-interface-list=WAN dst-address-list=UPDATE-HOSTS protocol=tcp dst-port=443 comment=DMZ-WAN-10
/ip firewall filter add chain=forward action=accept in-interface-list=DMZ out-interface-list=WAN protocol=icmp icmp-options=8 comment=DMZ-WAN-20
/ip firewall filter add chain=forward action=accept in-interface-list=DMZ out-interface-list=WAN protocol=udp dst-port=53,123 comment=DMZ-WAN-30
/ip firewall filter add chain=forward action=accept in-interface-list=WAN out-interface-list=DMZ dst-address-list=H-172.16.50.10 protocol=tcp dst-port=443 comment=WAN-DMZ-10
/ip firewall filter add chain=forward action=accept in-interface-list=WAN out-interface-list=DMZ dst-address-list=WEB-SERVERS protocol=tcp dst-port=80 comment=WAN-DMZ-20
/ip firewall filter add chain=forward action=reject reject-with=icmp-admin-prohibited in-interface-list=LAN out-interface-list=DMZ src-address-list=PRINTERS comment=LAN-DMZ-10
/ip firewall filter add chain=forward action=accept in-interface-list=LAN out-interface-list=DMZ dst-address-list=N-172.16.50.0_24 protocol=tcp dst-port=22 comment=LAN-DMZ-20
/ip firewall filter add chain=forward action=accept in-interface-list=LAN out-interface-list=DMZ protocol=tcp dst-port=3389 disabled=yes comment=LAN-DMZ-30
/ip firewall filter add chain=forward action=accept in-interface-list=LAN out-interface-list=DMZ comment=LAN-DMZ-default
/ip firewall filter add chain=forward action=accept in-interface-list=LAN out-interface-list=VPN protocol=47 comment=LAN-VPN-10
/ip firewall filter add chain=forward action=accept in-interface-list=LAN out-interface-list=VPN dst-address-list=BRANCH-NETS comment=LAN-VPN-20
/ip firewall filter add chain=forward action=drop comment="FCT default deny"
/ip firewall nat add chain=srcnat action=masquerade out-interface=ether2 src-address-list=LAN-NETS comment=snat-100
/ip firewall nat add chain=srcnat action=src-nat to-addresses=198.51.100.19 out-interface=ether2 src-address-list=N-172.16.50.0_24 comment=snat-110
/ip firewall nat add chain=dstnat action=dst-nat dst-address=198.51.100.19 in-interface-list=WAN protocol=tcp dst-port=443 to-addresses=172.16.50.10 to-ports=443 comment=dnat-10
/ip firewall nat add chain=dstnat action=dst-nat dst-address=198.51.100.18 in-interface-list=WAN protocol=tcp dst-port=8080 to-addresses=172.16.50.11 to-ports=80 comment=dnat-20
/system logging action add name=fct-10.50.1.60 target=remote remote=10.50.1.60 remote-port=514
/system logging add action=fct-10.50.1.60 topics=firewall
/system logging add action=fct-10.50.1.60 topics=info
