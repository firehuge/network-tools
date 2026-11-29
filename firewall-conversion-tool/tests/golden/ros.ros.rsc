# Firewall Conversion Tool: mikrotik -> MikroTik RouterOS 7. Review rules with FCT-REVIEW comments (disabled) before use.
/system identity set name=fct-chr-synthetic
/ip dns set servers=10.40.1.53,9.9.9.9
/system ntp client set enabled=yes
/system ntp client servers add address=10.40.1.53
/system clock set time-zone-name=America/Chicago
/interface ethernet set [ find default-name=ether2 ] comment=uplink
/ip address add address=198.51.100.2/29 interface=ether2
/ip address add address=198.51.100.3/29 interface=ether2
/interface set [ find name=ether3 ] disabled=yes
/interface vlan add name=ether4.30 interface=ether4 vlan-id=30
/ip address add address=10.40.30.1/24 interface=ether4.30
/interface vlan add name=ether5.40 interface=ether5 vlan-id=40
/ip address add address=172.16.40.1/24 interface=ether5.40
/interface ethernet set [ find default-name=ether4 ] comment="LAN bridge"
/ip address add address=10.40.1.1/24 interface=ether4
/interface bridge add name=lo0 comment="loopback lo0"
/ip address add address=10.255.40.1/32 interface=lo0
/interface list add name=WAN comment="RouterOS interface list WAN"
/interface list add name=LAN comment="RouterOS interface list LAN"
/interface list add name=vlan30-guest comment="interface vlan30-guest"
/interface list add name=DMZ comment="RouterOS interface list DMZ"
/interface list add name=lo0 comment="interface lo0"
/interface list add name=VPN comment="interface VPN"
/interface list member add list=WAN interface=ether2
/interface list member add list=LAN interface=ether4
/interface list member add list=vlan30-guest interface=ether4.30
/interface list member add list=DMZ interface=ether5.40
/interface list member add list=lo0 interface=lo0
/ip firewall address-list add list=N-10.40.1.0_24 address=10.40.1.0/24
/ip firewall address-list add list=N-10.40.30.0_24 address=10.40.30.0/24
/ip firewall address-list add list=H-172.16.40.10 address=172.16.40.10/32
/ip firewall address-list add list=H-172.16.40.11 address=172.16.40.11/32
/ip firewall address-list add list=R-10.40.1.20-10.40.1.29 address=10.40.1.20-10.40.1.29
/ip firewall address-list add list=updates.example.com address=updates.example.com
/ip firewall address-list add list=N-192.0.2.0_24 address=192.0.2.0/24
/ip firewall address-list add list=N-10.70.0.0_16 address=10.70.0.0/16
/ip firewall address-list add list=H-10.40.1.53 address=10.40.1.53/32
/ip firewall address-list add list=N-172.16.40.0_24 address=172.16.40.0/24
/ip firewall address-list add list=H-198.51.100.3 address=198.51.100.3/32
/ip firewall address-list add list=H-198.51.100.2 address=198.51.100.2/32
/ip firewall address-list add list=LAN-NETS address=10.40.1.0/24
/ip firewall address-list add list=LAN-NETS address=10.40.30.0/24
/ip firewall address-list add list=WEB-SERVERS address=172.16.40.10/32
/ip firewall address-list add list=WEB-SERVERS address=172.16.40.11/32
/ip firewall address-list add list=PRINTERS address=10.40.1.20-10.40.1.29
/ip firewall address-list add list=UPDATE-HOSTS address=updates.example.com
/ip firewall address-list add list=BLOCKED address=192.0.2.0/24
/ip firewall address-list add list=BRANCH-NETS address=10.70.0.0/16
/ip route add dst-address=0.0.0.0/0 gateway=198.51.100.1 distance=1 comment=default
/ip route add dst-address=10.50.0.0/16 gateway=10.40.1.254 distance=1
/ip route add dst-address=10.99.0.0/16 blackhole distance=1
/ip firewall filter add chain=forward action=accept connection-state=established,related,untracked comment="FCT stateful"
/ip firewall filter add chain=forward action=drop connection-state=invalid comment="FCT invalid"
/ip firewall filter add chain=forward action=drop in-interface-list=WAN src-address-list=BLOCKED comment=block-bad-nets
/ip firewall filter add chain=forward action=accept in-interface-list=vlan30-guest out-interface-list=WAN protocol=tcp dst-port=80,443 comment=guest-web
/ip firewall filter add chain=forward action=accept in-interface-list=vlan30-guest out-interface-list=LAN dst-address-list=H-10.40.1.53 protocol=udp dst-port=53 comment=guest-dns
/ip firewall filter add chain=forward action=drop in-interface-list=vlan30-guest comment=guest-drop
/ip firewall filter add chain=forward action=accept in-interface-list=LAN out-interface-list=WAN src-address-list=LAN-NETS comment=lan-to-internet
/ip firewall filter add chain=forward action=accept in-interface-list=vlan30-guest out-interface-list=WAN src-address-list=LAN-NETS comment=lan-to-internet
/ip firewall filter add chain=forward action=accept in-interface-list=WAN out-interface-list=DMZ dst-address-list=H-172.16.40.10 protocol=tcp dst-port=443 comment=web-in
/ip firewall filter add chain=forward action=accept in-interface-list=WAN out-interface-list=DMZ dst-address-list=WEB-SERVERS protocol=tcp dst-port=80 comment=web-alt-in
/ip firewall filter add chain=forward action=accept in-interface-list=LAN out-interface-list=DMZ src-address-list=LAN-NETS dst-address-list=N-172.16.40.0_24 protocol=tcp dst-port=22 comment=lan-to-dmz-ssh
/ip firewall filter add chain=forward action=accept in-interface-list=vlan30-guest out-interface-list=DMZ src-address-list=LAN-NETS dst-address-list=N-172.16.40.0_24 protocol=tcp dst-port=22 comment=lan-to-dmz-ssh
/ip firewall filter add chain=forward action=accept in-interface-list=DMZ out-interface-list=WAN src-address-list=N-172.16.40.0_24 dst-address-list=UPDATE-HOSTS protocol=tcp dst-port=443 comment=dmz-updates
/ip firewall filter add chain=forward action=accept out-interface-list=LAN dst-address-list=H-10.40.1.53 protocol=udp dst-port=53 comment=dns-to-resolver
/ip firewall filter add chain=forward action=accept protocol=icmp icmp-options=8:0 comment=ping-anywhere
/ip firewall filter add chain=forward action=accept out-interface-list=VPN dst-address-list=BRANCH-NETS protocol=47 comment=gre-to-branch
/ip firewall filter add chain=forward action=reject reject-with=icmp-admin-prohibited in-interface-list=DMZ out-interface-list=LAN dst-address-list=PRINTERS comment=no-printers-from-dmz
/ip firewall filter add chain=forward action=accept in-interface-list=VPN out-interface-list=LAN src-address-list=BRANCH-NETS dst-address-list=LAN-NETS comment=branch-vpn
/ip firewall filter add chain=forward action=accept in-interface-list=VPN out-interface-list=vlan30-guest src-address-list=BRANCH-NETS dst-address-list=LAN-NETS comment=branch-vpn
/ip firewall filter add chain=forward action=accept protocol=tcp dst-port=3389 disabled=yes comment=old-rule
/ip firewall filter add chain=forward action=accept disabled=yes comment=l7-rule
/ip firewall filter add chain=forward action=drop comment=drop-all-else
/ip firewall filter add chain=forward action=drop comment="FCT default deny"
/ip firewall nat add chain=srcnat action=masquerade out-interface=ether2 src-address-list=LAN-NETS comment=lan-masq
/ip firewall nat add chain=srcnat action=src-nat to-addresses=198.51.100.3 out-interface-list=WAN src-address-list=N-172.16.40.0_24 comment=dmz-snat
/ip firewall nat add chain=dstnat action=dst-nat dst-address=198.51.100.3 in-interface-list=WAN protocol=tcp dst-port=443 to-addresses=172.16.40.10 to-ports=443 comment=web-dnat
/ip firewall nat add chain=dstnat action=dst-nat dst-address=198.51.100.2 in-interface-list=WAN protocol=tcp dst-port=8080 to-addresses=172.16.40.11 to-ports=80 comment=web-alt-dnat
/system logging action add name=fct-10.40.1.60 target=remote remote=10.40.1.60 remote-port=514
/system logging add action=fct-10.40.1.60 topics=firewall
/system logging add action=fct-10.40.1.60 topics=info
