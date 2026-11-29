# Firewall Conversion Tool: unifi -> MikroTik RouterOS 7. Review rules with FCT-REVIEW comments (disabled) before use.
/interface ethernet set [ find default-name=ether2 ] comment="UniFi LAN port / switch uplink (VLAN parent)"
/interface ethernet set [ find default-name=ether3 ] comment="Internet 1"
/ip address add address=203.0.113.40/29 interface=ether3
/interface ethernet set [ find default-name=ether4 ] comment="Internet 2"
/ip dhcp-client add interface=ether4 add-default-route=yes disabled=no
/interface ethernet set [ find default-name=ether5 ] comment="UniFi network Default (corporate)"
/ip address add address=10.70.1.1/24 interface=ether5
/interface vlan add name=ether2.20 interface=ether2 vlan-id=20 comment="UniFi network IoT (corporate)"
/ip address add address=10.70.20.1/24 interface=ether2.20
/interface vlan add name=ether2.30 interface=ether2 vlan-id=30 comment="UniFi network Guest (guest)"
/ip address add address=10.70.30.1/24 interface=ether2.30
/interface vlan add name=ether2.40 interface=ether2 vlan-id=40 comment="UniFi network Servers (corporate)"
/ip address add address=10.70.40.1/24 interface=ether2.40
/interface list add name=INTERNAL comment="UniFi zone Internal (internal)"
/interface list add name=EXTERNAL comment="UniFi zone External (external)"
/interface list add name=VPN comment="UniFi zone Vpn (vpn)"
/interface list add name=HOTSPOT comment="UniFi zone Hotspot (hotspot)"
/interface list add name=IOT_ZONE comment="UniFi zone IoT Zone (custom)"
/interface list member add list=INTERNAL interface=ether5
/interface list member add list=INTERNAL interface=ether2.40
/interface list member add list=EXTERNAL interface=ether3
/interface list member add list=EXTERNAL interface=ether4
/interface list member add list=HOTSPOT interface=ether2.30
/interface list member add list=IOT_ZONE interface=ether2.20
/ip firewall address-list add list=H-10.70.40.20 address=10.70.40.20/32
/ip firewall address-list add list=H-10.70.40.21 address=10.70.40.21/32
/ip firewall address-list add list=R-10.70.20.50-10.70.20.59 address=10.70.20.50-10.70.20.59
/ip firewall address-list add list=N-10.70.20.0_24 address=10.70.20.0/24
/ip firewall address-list add list=N-10.70.1.0_24 address=10.70.1.0/24
/ip firewall address-list add list=H-192.0.2.53 address=192.0.2.53/32
/ip firewall address-list add list=H-10.70.1.50 address=10.70.1.50/32
/ip firewall address-list add list=N-172.16.70.0_24 address=172.16.70.0/24
/ip firewall address-list add list=N-10.70.40.0_24 address=10.70.40.0/24
/ip firewall address-list add list=H-10.70.1.99 address=10.70.1.99/32
/ip firewall address-list add list=H-203.0.113.40 address=203.0.113.40/32
/ip firewall address-list add list=N-198.51.100.0_24 address=198.51.100.0/24
/ip firewall address-list add list=H-10.70.40.30 address=10.70.40.30/32
/ip firewall address-list add list=H-203.0.113.42 address=203.0.113.42/32
/ip firewall address-list add list=NAS_hosts address=10.70.40.20/32
/ip firewall address-list add list=NAS_hosts address=10.70.40.21/32
/ip firewall address-list add list=Cameras address=10.70.20.50-10.70.20.59
/ip route add dst-address=0.0.0.0/0 gateway=203.0.113.41 distance=1 comment="Internet 1 gateway"
/ip route add dst-address=0.0.0.0/0 gateway=ether4 distance=10 comment="Internet 2 (DHCP / PPPoE default route)"
/ip route add dst-address=172.16.80.0/24 gateway=10.70.40.254 distance=1 comment="Lab subnet"
/ip route add dst-address=10.99.0.0/16 blackhole distance=1 comment=Sinkhole
/ip route add dst-address=172.16.90.0/24 gateway=10.70.1.254 distance=1 disabled=yes comment="Old route"
/ip firewall filter add chain=forward action=accept connection-state=established,related,untracked comment="FCT stateful"
/ip firewall filter add chain=forward action=drop connection-state=invalid comment="FCT invalid"
/ip firewall filter add chain=forward action=accept in-interface-list=INTERNAL out-interface-list=EXTERNAL comment=Internal_to_Internet
/ip firewall filter add chain=forward action=drop in-interface-list=IOT_ZONE out-interface-list=EXTERNAL src-address-list=Cameras log=yes log-prefix=Block_cameras_out comment=Block_cameras_out
/ip firewall filter add chain=forward action=accept in-interface-list=IOT_ZONE out-interface-list=EXTERNAL src-address-list=N-10.70.20.0_24 protocol=tcp dst-port=80,443,8080-8081 comment=IoT_web_out
/ip firewall filter add chain=forward action=accept in-interface-list=INTERNAL out-interface-list=INTERNAL src-address-list=N-10.70.1.0_24 dst-address-list=NAS_hosts protocol=tcp dst-port=445 comment=Internal_to_NAS_SMB
/ip firewall filter add chain=forward action=accept in-interface-list=HOTSPOT out-interface-list=EXTERNAL dst-address-list=H-192.0.2.53 protocol=udp dst-port=53 comment=Guest_DNS_only
/ip firewall filter add chain=forward action=reject reject-with=tcp-reset in-interface-list=INTERNAL out-interface-list=EXTERNAL src-address-list=H-10.70.1.50 protocol=tcp dst-port=3074 time=21:00:00-23:59:00,mon,tue,wed,thu,fri comment=Kids_gaming_hours
/ip firewall filter add chain=forward action=reject reject-with=icmp-admin-prohibited in-interface-list=INTERNAL out-interface-list=EXTERNAL src-address-list=H-10.70.1.50 protocol=udp dst-port=3074 time=21:00:00-23:59:00,mon,tue,wed,thu,fri comment=Kids_gaming_hours
/ip firewall filter add chain=forward action=drop in-interface-list=INTERNAL out-interface-list=EXTERNAL disabled=yes comment=Block_social
/ip firewall filter add chain=forward action=accept in-interface-list=VPN out-interface-list=INTERNAL src-address-list=N-172.16.70.0_24 dst-address-list=N-10.70.40.0_24 comment=Branch_to_servers
/ip firewall filter add chain=forward action=drop in-interface-list=INTERNAL out-interface-list=INTERNAL src-address-list=!H-10.70.1.99 disabled=yes comment=Not_to_printers
/ip firewall filter add chain=forward action=accept in-interface-list=EXTERNAL out-interface-list=INTERNAL dst-address-list=H-10.70.40.20 protocol=tcp dst-port=8443 comment=pf-NAS_web
/ip firewall filter add chain=forward action=accept in-interface-list=EXTERNAL out-interface-list=INTERNAL src-address-list=N-198.51.100.0_24 dst-address-list=H-10.70.40.20 protocol=tcp dst-port=27015 disabled=yes comment=pf-Game_server
/ip firewall filter add chain=forward action=accept in-interface-list=EXTERNAL out-interface-list=INTERNAL src-address-list=N-198.51.100.0_24 dst-address-list=H-10.70.40.20 protocol=udp dst-port=27015 disabled=yes comment=pf-Game_server
/ip firewall filter add chain=forward action=drop comment="FCT default deny"
/ip firewall nat add chain=dstnat action=dst-nat dst-address=203.0.113.40 in-interface-list=EXTERNAL protocol=tcp dst-port=443 to-addresses=10.70.40.20 to-ports=8443 comment=pf-NAS_web
/ip firewall nat add chain=dstnat action=dst-nat dst-address=203.0.113.40 in-interface-list=EXTERNAL src-address-list=N-198.51.100.0_24 protocol=tcp dst-port=27015 to-addresses=10.70.40.30 disabled=yes comment=pf-Game_server
/ip firewall nat add chain=dstnat action=dst-nat dst-address=203.0.113.40 in-interface-list=EXTERNAL src-address-list=N-198.51.100.0_24 protocol=udp dst-port=27015 to-addresses=10.70.40.30 disabled=yes comment=pf-Game_server
/ip firewall nat add chain=srcnat action=src-nat to-addresses=203.0.113.42 out-interface=ether3 src-address-list=N-10.70.40.0_24 comment=nat-Servers_via_second_IP
/ip firewall nat add chain=srcnat action=masquerade out-interface=ether3 src-address-list=N-10.70.20.0_24 comment=nat-Masquerade_IoT
