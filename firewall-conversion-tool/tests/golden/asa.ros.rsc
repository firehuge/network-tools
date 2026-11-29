# Firewall Conversion Tool: asa -> MikroTik RouterOS 7. Review rules with FCT-REVIEW comments (disabled) before use.
/system identity set name=SYNTH-ASA-01
/ip dns set servers=192.0.2.53,198.51.100.53
/system ntp client set enabled=yes
/system ntp client servers add address=192.0.2.123
/system clock set time-zone-name="CST -6"
/interface ethernet set [ find default-name=ether2 ] comment="internet uplink"
/ip address add address=203.0.113.2/29 interface=ether2
/interface vlan add name=ether3.10 interface=ether3 vlan-id=10
/ip address add address=10.10.1.1/24 interface=ether3.10
/interface vlan add name=ether3.20 interface=ether3 vlan-id=20 comment=voice
/ip address add address=10.10.20.1/24 interface=ether3.20
/ip address add address=172.16.5.1/24 interface=ether4
/interface bonding add name=bond1 mode=802.3ad slaves=ether5,ether6
/ip address add address=10.10.30.1/24 interface=bond1
/interface ethernet set [ find default-name=ether7 ] comment="backup ISP"
/ip dhcp-client add interface=ether7 add-default-route=yes disabled=no
/interface set [ find name=ether8 ] disabled=yes
/ip address add address=192.0.2.250/24 interface=ether9
/interface list add name=outside comment="ASA nameif outside, security-level 0"
/interface list add name=inside comment="ASA nameif inside, security-level 100"
/interface list add name=voice comment="ASA nameif voice, security-level 90"
/interface list add name=dmz comment="ASA nameif dmz, security-level 50"
/interface list add name=servers comment="ASA nameif servers, security-level 60"
/interface list add name=backup comment="ASA nameif backup, security-level 0"
/interface list add name=management comment="ASA nameif management, security-level 100"
/interface list add name=vti-branch comment="ASA nameif vti-branch, security-level 0"
/interface list add name=vpn comment="FCT: tunnel interfaces for ASA crypto-map peers"
/interface list member add list=outside interface=ether2
/interface list member add list=inside interface=ether3.10
/interface list member add list=voice interface=ether3.20
/interface list member add list=dmz interface=ether4
/interface list member add list=servers interface=bond1
/interface list member add list=backup interface=ether7
/interface list member add list=management interface=ether9
/ip firewall address-list add list=DNS1 address=192.0.2.53/32
/ip firewall address-list add list=H_WEB address=172.16.5.10/32
/ip firewall address-list add list=H_WEB2 address=172.16.5.11/32
/ip firewall address-list add list=H_MAIL address=172.16.5.25/32
/ip firewall address-list add list=N_INSIDE address=10.10.1.0/24
/ip firewall address-list add list=N_VOICE address=10.10.20.0/24
/ip firewall address-list add list=N_BRANCH address=10.200.0.0/16
/ip firewall address-list add list=N_BRANCH2 address=10.201.0.0/16
/ip firewall address-list add list=R_DHCP address=10.10.1.100-10.10.1.199
/ip firewall address-list add list=F_UPDATES address=updates.example.com
/ip firewall address-list add list=POOL_OUT address=203.0.113.5-203.0.113.6
/ip firewall address-list add list=H-172.16.5.10 address=172.16.5.10/32
/ip firewall address-list add list=N-10.10.30.0-24 address=10.10.30.0/24
/ip firewall address-list add list=H_WEB2-mapped address=203.0.113.3/32
/ip firewall address-list add list=H_MAIL-mapped address=203.0.113.4/32
/ip firewall address-list add list=H-192.0.2.53 address=192.0.2.53/32
/ip firewall address-list add list=N-172.16.5.0-24 address=172.16.5.0/24
/ip firewall address-list add list=IF-outside address=203.0.113.2/32
/ip firewall address-list add list=G_INSIDE address=10.10.1.0/24
/ip firewall address-list add list=G_INSIDE address=10.10.20.0/24
/ip firewall address-list add list=G_SERVERS address=172.16.5.10/32
/ip firewall address-list add list=G_SERVERS address=172.16.5.25/32
/ip firewall address-list add list=G_ALL_INT address=10.10.1.0/24
/ip firewall address-list add list=G_ALL_INT address=10.10.20.0/24
/ip firewall address-list add list=G_ALL_INT address=10.10.30.0/24
/ip route add dst-address=0.0.0.0/0 gateway=203.0.113.1 distance=1
/ip route add dst-address=10.50.0.0/16 gateway=10.10.1.254 distance=1
/ip route add dst-address=10.99.0.0/16 blackhole distance=1
/ip firewall filter add chain=forward action=accept connection-state=established,related,untracked comment="FCT stateful"
/ip firewall filter add chain=forward action=drop connection-state=invalid comment="FCT invalid"
/ip firewall filter add chain=forward action=accept in-interface-list=vpn out-interface-list=inside src-address-list=N_BRANCH dst-address-list=G_INSIDE log=yes log-prefix=OUTSIDE_MAP-10-vpn-i comment=OUTSIDE_MAP-10-vpn-in
/ip firewall filter add chain=forward action=accept in-interface-list=vpn out-interface-list=voice src-address-list=N_BRANCH dst-address-list=G_INSIDE log=yes log-prefix=OUTSIDE_MAP-10-vpn-i comment=OUTSIDE_MAP-10-vpn-in
/ip firewall filter add chain=forward action=accept in-interface-list=outside out-interface-list=dmz dst-address-list=H_WEB protocol=tcp dst-port=80,443 log=yes log-prefix=OUTSIDE_IN-1 comment=OUTSIDE_IN-1
/ip firewall filter add chain=forward action=accept in-interface-list=outside out-interface-list=dmz dst-address-list=H_WEB2 protocol=tcp dst-port=443 log=yes log-prefix=OUTSIDE_IN-2 comment=OUTSIDE_IN-2
/ip firewall filter add chain=forward action=accept in-interface-list=outside out-interface-list=dmz dst-address-list=H_MAIL protocol=tcp dst-port=25 log=yes log-prefix=OUTSIDE_IN-3 comment=OUTSIDE_IN-3
/ip firewall filter add chain=forward action=drop in-interface-list=outside log=yes log-prefix=OUTSIDE_IN-4 comment=OUTSIDE_IN-4
/ip firewall filter add chain=forward action=accept in-interface-list=inside out-interface-list=dmz src-address-list=G_INSIDE dst-address-list=G_SERVERS protocol=tcp dst-port=22,8443 log=yes log-prefix=INSIDE_IN-1 comment=INSIDE_IN-1
/ip firewall filter add chain=forward action=accept in-interface-list=inside out-interface-list=dmz src-address-list=G_INSIDE dst-address-list=G_SERVERS protocol=udp dst-port=53 log=yes log-prefix=INSIDE_IN-1 comment=INSIDE_IN-1
/ip firewall filter add chain=forward action=accept in-interface-list=inside out-interface-list=dmz src-address-list=G_INSIDE dst-address-list=G_SERVERS protocol=icmp icmp-options=8 log=yes log-prefix=INSIDE_IN-1 comment=INSIDE_IN-1
/ip firewall filter add chain=forward action=accept in-interface-list=inside src-address-list=G_INSIDE protocol=tcp dst-port=80,443 time=08:00:00-18:00:00,mon,tue,wed,thu,fri log=yes log-prefix=INSIDE_IN-2 comment=INSIDE_IN-2
/ip firewall filter add chain=forward action=accept in-interface-list=inside out-interface-list=outside src-address-list=N_INSIDE dst-address-list=H-192.0.2.53 protocol=tcp dst-port=53 log=yes log-prefix=INSIDE_IN-3 comment=INSIDE_IN-3
/ip firewall filter add chain=forward action=accept in-interface-list=inside out-interface-list=outside src-address-list=N_INSIDE dst-address-list=H-192.0.2.53 protocol=udp dst-port=53 log=yes log-prefix=INSIDE_IN-3 comment=INSIDE_IN-3
/ip firewall filter add chain=forward action=accept in-interface-list=inside protocol=icmp icmp-options=8 log=yes log-prefix=INSIDE_IN-4 comment=INSIDE_IN-4
/ip firewall filter add chain=forward action=accept in-interface-list=inside out-interface-list=dmz src-address-list=N_INSIDE dst-address-list=H_WEB protocol=tcp dst-port=8000-8010 log=yes log-prefix=INSIDE_IN-5 disabled=yes comment=INSIDE_IN-5
/ip firewall filter add chain=forward action=accept in-interface-list=inside out-interface-list=vpn src-address-list=G_INSIDE dst-address-list=N_BRANCH log=yes log-prefix=INSIDE_IN-6 comment=INSIDE_IN-6
/ip firewall filter add chain=forward action=accept in-interface-list=inside log=yes log-prefix=INSIDE_IN-7 comment=INSIDE_IN-7
/ip firewall filter add chain=forward action=accept in-interface-list=dmz out-interface-list=outside src-address-list=G_SERVERS dst-address-list=DNS1 protocol=udp dst-port=514 src-port=1024-65535 log=yes log-prefix=DMZ_IN-1 disabled=yes comment="DMZ_IN-1 FCT-REVIEW: schedule MAINT-2027 not convertible"
/ip firewall filter add chain=forward action=drop in-interface-list=dmz out-interface-list=inside src-address-list=G_SERVERS dst-address-list=G_ALL_INT log=yes log-prefix=DMZ_IN-2 comment=DMZ_IN-2
/ip firewall filter add chain=forward action=drop in-interface-list=dmz out-interface-list=voice src-address-list=G_SERVERS dst-address-list=G_ALL_INT log=yes log-prefix=DMZ_IN-2 comment=DMZ_IN-2
/ip firewall filter add chain=forward action=drop in-interface-list=dmz out-interface-list=servers src-address-list=G_SERVERS dst-address-list=G_ALL_INT log=yes log-prefix=DMZ_IN-2 comment=DMZ_IN-2
/ip firewall filter add chain=forward action=accept in-interface-list=dmz src-address-list=N-172.16.5.0-24 protocol=tcp dst-port=8080 log=yes log-prefix=DMZ_IN-3 comment=DMZ_IN-3
/ip firewall filter add chain=forward action=accept in-interface-list=dmz out-interface-list=outside src-address-list=H-172.16.5.10 dst-address-list=IF-outside protocol=udp dst-port=123 log=yes log-prefix=DMZ_IN-4 comment=DMZ_IN-4
/ip firewall filter add chain=forward action=accept in-interface-list=voice out-interface-list=outside log=yes log-prefix=seclevel-voice comment=seclevel-voice
/ip firewall filter add chain=forward action=accept in-interface-list=voice out-interface-list=dmz log=yes log-prefix=seclevel-voice comment=seclevel-voice
/ip firewall filter add chain=forward action=accept in-interface-list=voice out-interface-list=servers log=yes log-prefix=seclevel-voice comment=seclevel-voice
/ip firewall filter add chain=forward action=accept in-interface-list=voice out-interface-list=backup log=yes log-prefix=seclevel-voice comment=seclevel-voice
/ip firewall filter add chain=forward action=accept in-interface-list=voice out-interface-list=vti-branch log=yes log-prefix=seclevel-voice comment=seclevel-voice
/ip firewall filter add chain=forward action=accept in-interface-list=voice out-interface-list=vpn log=yes log-prefix=seclevel-voice comment=seclevel-voice
/ip firewall filter add chain=forward action=accept in-interface-list=servers out-interface-list=outside log=yes log-prefix=seclevel-servers comment=seclevel-servers
/ip firewall filter add chain=forward action=accept in-interface-list=servers out-interface-list=dmz log=yes log-prefix=seclevel-servers comment=seclevel-servers
/ip firewall filter add chain=forward action=accept in-interface-list=servers out-interface-list=backup log=yes log-prefix=seclevel-servers comment=seclevel-servers
/ip firewall filter add chain=forward action=accept in-interface-list=servers out-interface-list=vti-branch log=yes log-prefix=seclevel-servers comment=seclevel-servers
/ip firewall filter add chain=forward action=accept in-interface-list=servers out-interface-list=vpn log=yes log-prefix=seclevel-servers comment=seclevel-servers
/ip firewall filter add chain=forward action=accept in-interface-list=backup out-interface-list=outside log=yes log-prefix=seclevel-backup comment=seclevel-backup
/ip firewall filter add chain=forward action=accept in-interface-list=backup out-interface-list=vti-branch log=yes log-prefix=seclevel-backup comment=seclevel-backup
/ip firewall filter add chain=forward action=accept in-interface-list=backup out-interface-list=vpn log=yes log-prefix=seclevel-backup comment=seclevel-backup
/ip firewall filter add chain=forward action=accept in-interface-list=vti-branch out-interface-list=outside log=yes log-prefix=seclevel-vti-branch comment=seclevel-vti-branch
/ip firewall filter add chain=forward action=accept in-interface-list=vti-branch out-interface-list=backup log=yes log-prefix=seclevel-vti-branch comment=seclevel-vti-branch
/ip firewall filter add chain=forward action=accept in-interface-list=vti-branch out-interface-list=vpn log=yes log-prefix=seclevel-vti-branch comment=seclevel-vti-branch
/ip firewall filter add chain=forward action=drop comment="FCT default deny"
/ip firewall nat add chain=srcnat action=accept src-address-list=G_INSIDE dst-address-list=N_BRANCH comment=nat-manual-1
/ip firewall nat add chain=srcnat action=src-nat to-addresses=203.0.113.5-203.0.113.6 out-interface-list=outside src-address-list=N_VOICE comment=nat-manual-2
/ip firewall nat add chain=dstnat action=dst-nat dst-address=203.0.113.3 in-interface-list=outside protocol=tcp dst-port=8443 to-addresses=172.16.5.11 to-ports=443 comment=H_WEB2-nat
/ip firewall nat add chain=srcnat action=netmap src-address=172.16.5.25 to-addresses=203.0.113.4 out-interface-list=outside comment=H_MAIL-nat
/ip firewall nat add chain=dstnat action=netmap dst-address=203.0.113.4 to-addresses=172.16.5.25 comment=H_MAIL-nat
/ip firewall nat add chain=srcnat action=masquerade out-interface=ether2 src-address-list=N_INSIDE comment=N_INSIDE-nat
/ip firewall nat add chain=srcnat action=masquerade out-interface=ether2 comment=nat-after-3
/system logging action add name=fct-192.0.2.10 target=remote remote=192.0.2.10 remote-port=514
/system logging add action=fct-192.0.2.10 topics=firewall
/system logging add action=fct-192.0.2.10 topics=info
