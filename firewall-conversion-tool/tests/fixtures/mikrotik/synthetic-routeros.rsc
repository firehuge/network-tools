# 2026-11-29 10:00:00 by RouterOS 7.24.7
# software id = SYNTHETIC-FCT-FIXTURE
# SYNTHETIC lab fixture for the Firewall Conversion Tool: invented names and documentation / private addresses only.
/interface bridge
add comment="LAN bridge" name=bridge-lan
add name=lo0
/interface ethernet
set [ find default-name=ether1 ] comment=uplink name=ether1-wan
set [ find default-name=ether5 ] disabled=yes
/interface vlan
add interface=bridge-lan name=vlan30-guest vlan-id=30
add interface=ether4 name=vlan40-dmz vlan-id=40
/interface list
add name=WAN
add name=LAN
add name=DMZ
/ip ipsec profile
add dh-group=modp2048 enc-algorithm=aes-256 hash-algorithm=sha256 name=prof-branch
/ip ipsec peer
add address=203.0.113.50/32 exchange-mode=ike2 name=BRANCH profile=prof-branch
/ip ipsec identity
add peer=BRANCH
/ip ipsec proposal
add auth-algorithms=sha256 enc-algorithms=aes-256-gcm name=prop-branch pfs-group=modp2048
/interface bridge port
add bridge=bridge-lan interface=ether2
add bridge=bridge-lan interface=ether3
/interface list member
add interface=ether1-wan list=WAN
add interface=bridge-lan list=LAN
add interface=vlan30-guest list=LAN
add interface=vlan40-dmz list=DMZ
/ip address
add address=10.40.1.1/24 interface=bridge-lan network=10.40.1.0
add address=10.40.30.1/24 interface=vlan30-guest network=10.40.30.0
add address=172.16.40.1/24 interface=vlan40-dmz network=172.16.40.0
add address=198.51.100.2/29 interface=ether1-wan network=198.51.100.0
add address=198.51.100.3/29 interface=ether1-wan network=198.51.100.0
add address=10.255.40.1/32 interface=lo0 network=10.255.40.1
/ip dns
set servers=10.40.1.53,9.9.9.9
/ip firewall address-list
add address=10.40.1.0/24 list=LAN-NETS
add address=10.40.30.0/24 list=LAN-NETS
add address=172.16.40.10 comment="web server" list=WEB-SERVERS
add address=172.16.40.11 list=WEB-SERVERS
add address=10.40.1.20-10.40.1.29 list=PRINTERS
add address=updates.example.com list=UPDATE-HOSTS
add address=192.0.2.0/24 list=BLOCKED
add address=10.70.0.0/16 list=BRANCH-NETS
/ip firewall filter
add action=accept chain=input comment="mgmt ssh from LAN" dst-port=22 in-interface-list=LAN protocol=tcp
add action=drop chain=input in-interface-list=WAN
add action=fasttrack-connection chain=forward connection-state=established,related hw-offload=yes
add action=accept chain=forward connection-state=established,related,untracked
add action=drop chain=forward connection-state=invalid
add action=drop chain=forward comment="block bad nets" src-address-list=BLOCKED
add action=jump chain=forward comment="guest policy" in-interface=vlan30-guest jump-target=guest
add action=accept chain=forward comment="lan to internet" in-interface-list=LAN out-interface-list=WAN src-address-list=LAN-NETS
add action=accept chain=forward comment="web in" connection-nat-state=dstnat dst-address=172.16.40.10 dst-port=443 in-interface-list=WAN protocol=tcp
add action=accept chain=forward comment="web alt in" dst-address-list=WEB-SERVERS dst-port=80 in-interface-list=WAN protocol=tcp
add action=accept chain=forward comment="lan to dmz ssh" dst-address=172.16.40.0/24 dst-port=22 protocol=tcp src-address-list=LAN-NETS
add action=accept chain=forward comment="dmz updates" dst-address-list=UPDATE-HOSTS dst-port=443 out-interface-list=WAN protocol=tcp src-address=172.16.40.0/24
add action=accept chain=forward comment="dns to resolver" dst-address=10.40.1.53 dst-port=53 protocol=udp
add action=accept chain=forward comment="ping anywhere" icmp-options=8:0 protocol=icmp
add action=accept chain=forward comment="gre to branch" dst-address-list=BRANCH-NETS protocol=gre
add action=reject chain=forward comment="no printers from dmz" dst-address-list=PRINTERS in-interface-list=DMZ reject-with=icmp-network-unreachable
add action=accept chain=forward comment="branch vpn" dst-address-list=LAN-NETS src-address-list=BRANCH-NETS
add action=accept chain=forward comment="old rule" disabled=yes dst-port=3389 protocol=tcp
add action=accept chain=forward comment="l7 rule" layer7-protocol=youtube
add action=drop chain=forward comment="drop all else"
add action=accept chain=guest comment="guest web" dst-port=80,443 out-interface-list=WAN protocol=tcp
add action=accept chain=guest comment="guest dns" dst-address=10.40.1.53 dst-port=53 protocol=udp
add action=drop chain=guest comment="guest drop"
add action=accept chain=unused-chain
/ip firewall nat
add action=accept chain=srcnat comment="no nat to branch" dst-address-list=BRANCH-NETS
add action=masquerade chain=srcnat comment="lan masq" out-interface-list=WAN src-address-list=LAN-NETS
add action=src-nat chain=srcnat comment="dmz snat" src-address=172.16.40.0/24 out-interface=ether1-wan to-addresses=198.51.100.3
add action=dst-nat chain=dstnat comment="web dnat" dst-address=198.51.100.3 dst-port=443 in-interface-list=WAN protocol=tcp to-addresses=172.16.40.10 to-ports=443
add action=dst-nat chain=dstnat comment="web alt dnat" dst-port=8080 in-interface=ether1-wan protocol=tcp to-addresses=172.16.40.11 to-ports=80
add action=redirect chain=dstnat comment="dns redirect" dst-port=53 protocol=udp to-ports=53
/ip ipsec policy
add dst-address=10.70.0.0/16 peer=BRANCH proposal=prop-branch src-address=10.40.1.0/24 tunnel=yes
add dst-address=10.70.0.0/16 peer=BRANCH proposal=prop-branch src-address=10.40.30.0/24 tunnel=yes
/ip route
add comment=default distance=1 gateway=198.51.100.1
add dst-address=10.50.0.0/16 gateway=10.40.1.254
add blackhole dst-address=10.99.0.0/16
/ip service
set telnet disabled=yes
set winbox address=10.40.1.0/24
/system clock
set time-zone-name=America/Chicago
/system identity
set name=fct-chr-synthetic
/system logging action
add name=remote1 remote=10.40.1.60 target=remote
/system ntp client servers
add address=10.40.1.53
