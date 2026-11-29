# Firewall Conversion Tool: edgeos -> MikroTik RouterOS 7. Review rules with FCT-REVIEW comments (disabled) before use.
/system identity set name=fct-er-synthetic
/ip dns set servers=192.0.2.53
/system ntp client set enabled=yes
/system ntp client servers add address=0.ubnt.pool.ntp.org
/system clock set time-zone-name=America/Chicago
/interface ethernet set [ find default-name=ether2 ] comment=WAN
/ip address add address=203.0.113.20/29 interface=ether2
/interface ethernet set [ find default-name=ether3 ] comment=Guest
/ip address add address=10.60.30.1/24 interface=ether3
/interface bonding add name=bond1 mode=802.3ad slaves=ether-unmapped
/ip address add address=10.60.40.1/24 interface=bond1
/interface ethernet set [ find default-name=ether4 ] comment=LAN
/ip address add address=10.60.1.1/24 interface=ether4
/interface vlan add name=ether4.20 interface=ether4 vlan-id=20 comment=Cameras
/ip address add address=10.60.20.1/24 interface=ether4.20
/interface bridge add name=lo0 comment="loopback lo"
/interface list add name=eth0 comment="interface eth0"
/interface list add name=eth3 comment="interface eth3"
/interface list add name=bond0 comment="interface bond0"
/interface list add name=switch0 comment="interface switch0"
/interface list add name=switch0.20 comment="interface switch0.20"
/interface list add name=ipsec-198.51.10 comment="interface ipsec-198.51.10"
/interface list member add list=eth0 interface=ether2
/interface list member add list=eth3 interface=ether3
/interface list member add list=bond0 interface=bond1
/interface list member add list=switch0 interface=ether4
/interface list member add list=switch0.20 interface=ether4.20
/ip firewall address-list add list=H-10.60.1.20 address=10.60.1.20/32
/ip firewall address-list add list=H-10.60.1.21 address=10.60.1.21/32
/ip firewall address-list add list=R-10.60.20.50-10.60.20.59 address=10.60.20.50-10.60.20.59
/ip firewall address-list add list=N-10.60.1.0_24 address=10.60.1.0/24
/ip firewall address-list add list=N-10.60.20.0_24 address=10.60.20.0/24
/ip firewall address-list add list=H-192.0.2.53 address=192.0.2.53/32
/ip firewall address-list add list=H-10.60.1.99 address=10.60.1.99/32
/ip firewall address-list add list=N-10.60.30.0_24 address=10.60.30.0/24
/ip firewall address-list add list=H-203.0.113.21 address=203.0.113.21/32
/ip firewall address-list add list=H-203.0.113.20 address=203.0.113.20/32
/ip firewall address-list add list=NAS-HOSTS address=10.60.1.20/32
/ip firewall address-list add list=NAS-HOSTS address=10.60.1.21/32
/ip firewall address-list add list=CAMERAS address=10.60.20.50-10.60.20.59
/ip firewall address-list add list=LAN-NETS address=10.60.1.0/24
/ip firewall address-list add list=LAN-NETS address=10.60.20.0/24
/ip route add dst-address=0.0.0.0/0 gateway=203.0.113.17 distance=1
/ip route add dst-address=172.16.60.0/24 gateway=10.60.40.254 distance=5
/ip route add dst-address=10.99.0.0/16 blackhole distance=1
/ip firewall filter add chain=forward action=accept connection-state=established,related,untracked comment="FCT stateful"
/ip firewall filter add chain=forward action=drop connection-state=invalid comment="FCT invalid"
/ip firewall filter add chain=forward action=accept in-interface-list=eth0 out-interface-list=switch0 dst-address-list=H-10.60.1.20 protocol=tcp dst-port=8443 log=yes log-prefix=WAN_IN-30 comment=WAN_IN-30
/ip firewall filter add chain=forward action=accept in-interface-list=eth3 out-interface-list=eth0 dst-address-list=H-192.0.2.53 protocol=udp dst-port=53 comment=GUEST_IN-10
/ip firewall filter add chain=forward action=accept in-interface-list=eth3 protocol=tcp dst-port=80,443 comment=GUEST_IN-20
/ip firewall filter add chain=forward action=drop in-interface-list=switch0 src-address-list=CAMERAS dst-address-list=!LAN-NETS comment=LAN_IN-10
/ip firewall filter add chain=forward action=accept in-interface-list=switch0 src-address-list=LAN-NETS protocol=tcp dst-port=80,443,8080-8081 comment=LAN_IN-20
/ip firewall filter add chain=forward action=reject reject-with=tcp-reset in-interface-list=switch0 out-interface-list=switch0 dst-address-list=H-10.60.1.99 protocol=tcp dst-port=9100 disabled=yes comment=LAN_IN-30
/ip firewall filter add chain=forward action=reject reject-with=icmp-admin-prohibited in-interface-list=switch0 out-interface-list=switch0 dst-address-list=H-10.60.1.99 protocol=udp dst-port=9100 disabled=yes comment=LAN_IN-30
/ip firewall filter add chain=forward action=accept in-interface-list=switch0 comment=LAN_IN-default
/ip firewall filter add chain=forward action=drop in-interface-list=switch0.20 src-address-list=CAMERAS dst-address-list=!LAN-NETS comment=LAN_IN-10-2
/ip firewall filter add chain=forward action=accept in-interface-list=switch0.20 src-address-list=LAN-NETS protocol=tcp dst-port=80,443,8080-8081 comment=LAN_IN-20-2
/ip firewall filter add chain=forward action=reject reject-with=tcp-reset in-interface-list=switch0.20 out-interface-list=switch0 dst-address-list=H-10.60.1.99 protocol=tcp dst-port=9100 disabled=yes comment=LAN_IN-30-2
/ip firewall filter add chain=forward action=reject reject-with=icmp-admin-prohibited in-interface-list=switch0.20 out-interface-list=switch0 dst-address-list=H-10.60.1.99 protocol=udp dst-port=9100 disabled=yes comment=LAN_IN-30-2
/ip firewall filter add chain=forward action=accept in-interface-list=switch0.20 comment=LAN_IN-default
/ip firewall filter add chain=forward action=drop comment="FCT default deny"
/ip firewall nat add chain=srcnat action=masquerade out-interface=ether2 src-address-list=LAN-NETS comment=snat-5010
/ip firewall nat add chain=srcnat action=src-nat to-addresses=203.0.113.21 out-interface=ether2 src-address-list=N-10.60.30.0_24 comment=snat-5020
/ip firewall nat add chain=dstnat action=dst-nat dst-address=203.0.113.20 in-interface-list=eth0 protocol=tcp dst-port=443 to-addresses=10.60.1.20 to-ports=8443 comment=dnat-1
/system logging action add name=fct-192.0.2.10 target=remote remote=192.0.2.10 remote-port=514
/system logging add action=fct-192.0.2.10 topics=firewall
/system logging add action=fct-192.0.2.10 topics=info
