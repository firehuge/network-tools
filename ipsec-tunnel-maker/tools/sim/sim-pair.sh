#!/usr/bin/env bash
# One simulated tunnel: two strongSwan charon instances in network namespaces, joined by a veth "underlay", configured with the
# IKE/ESP proposal and lifetimes the tool negotiated for a vendor pair. Route-based mode uses XFRM interfaces (the Linux
# equivalent of a VTI / st0 / vpnt / xfrm / tunnel interface) with 0.0.0.0/0 selectors; policy mode uses narrowed selectors
# (crypto map / proxy IDs). Optional eBGP between two FRR instances over the tunnel interfaces.
# Usage: sudo tools/sim/sim-pair.sh <ike-proposal> <esp-proposal> <ike-life-s> <esp-life-s> <route|policy> <static|bgp>
# Prints one JSON line. Box-only: touches nothing but its own namespaces (itmvA, itmvB) and /tmp/itmv-sim. The PSK is random per run and
# lives only in /tmp/itmv-sim (deleted at the end).
set -u
IKE="$1"; ESP="$2"; IKEL="$3"; ESPL="$4"; MODE="$5"; RT="$6"
W=/tmp/itmv-sim; rm -rf "$W"; mkdir -p "$W/A" "$W/B"; chmod 700 "$W"
PSK=$(head -c 32 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 40)
cleanup() {
  for s in A B; do
    for p in "$W/$s/charon.pid" "$W/$s/frr/zebra.pid" "$W/$s/frr/bgpd.pid"; do [ -f "$p" ] && kill "$(cat "$p")" 2>/dev/null; done
  done
  sleep 0.3; ip netns del itmvA 2>/dev/null; ip netns del itmvB 2>/dev/null; rm -rf "$W"
}
[ -z "${KEEP:-}" ] && trap cleanup EXIT
ip netns del itmvA 2>/dev/null; ip netns del itmvB 2>/dev/null
ip netns add itmvA; ip netns add itmvB
ip link add itmA type veth peer name itmB
ip link set itmA netns itmvA; ip link set itmB netns itmvB
declare -A U=([A]=203.0.113.1 [B]=203.0.113.2) T=([A]=169.254.250.1 [B]=169.254.250.2) L=([A]=10.250.1.1 [B]=10.250.2.1) LN=([A]=10.250.1.0/24 [B]=10.250.2.0/24) ASN=([A]=65001 [B]=65002)
for s in A B; do
  o=$([ $s = A ] && echo B || echo A); ns=itmv$s
  ip -n $ns link set lo up; ip -n $ns addr add ${U[$s]}/30 dev itm$s; ip -n $ns link set itm$s up
  ip -n $ns addr add ${L[$s]}/32 dev lo; ip -n $ns route add blackhole ${LN[$s]}   # test LAN: host address + discard anchor (as the renderers do)
  if [ "$MODE" = route ]; then
    ip -n $ns link add xfrm42 type xfrm dev itm$s if_id 42; ip -n $ns addr add ${T[$s]}/30 dev xfrm42; ip -n $ns link set xfrm42 up
    [ "$RT" = static ] && ip -n $ns route add ${LN[$o]} via ${T[$o]} dev xfrm42
    LTS=0.0.0.0/0; RTS=0.0.0.0/0; IFID="if_id_in = 42
      if_id_out = 42"
  else
    ip -n $ns route add ${LN[$o]} via ${U[$o]} dev itm$s src ${L[$s]}
    LTS=${LN[$s]}; RTS=${LN[$o]}; IFID=""
  fi
  cat > "$W/$s/strongswan.conf" <<C
charon {
  load_modular = yes
  install_routes = no
  retransmit_tries = 3
  plugins {
    include /etc/strongswan.d/charon/*.conf
    vici { socket = unix://$W/$s/vici }
  }
  filelog { sim { path = $W/$s/charon.log
    default = 1
    ike = 2 } }
  syslog { daemon { default = -1 } }
}
C
  cat > "$W/$s/swanctl.conf" <<C
connections {
  itm {
    version = 2
    local_addrs = ${U[$s]}
    remote_addrs = ${U[$o]}
    proposals = $IKE
    rekey_time = ${IKEL}s
    dpd_delay = 10s
    $IFID
    local { auth = psk
      id = ${U[$s]} }
    remote { auth = psk
      id = ${U[$o]} }
    children {
      itm {
        esp_proposals = $ESP
        local_ts = $LTS
        remote_ts = $RTS
        rekey_time = ${ESPL}s
        $IFID
        start_action = $([ $s = A ] && echo none || echo trap)
      }
    }
  }
}
secrets { ike-itm { id-a = ${U[A]}
  id-b = ${U[B]}
  secret = "$PSK" } }
C
  chmod 600 "$W/$s/swanctl.conf"
  ip netns exec $ns unshare -m sh -c "mount -t tmpfs tmpfs /run && STRONGSWAN_CONF=$W/$s/strongswan.conf exec /usr/lib/ipsec/charon" >/dev/null 2>&1 &
  echo $! > "$W/$s/charon.pid"
done
for s in A B; do for k in $(seq 50); do [ -S "$W/$s/vici" ] && break; sleep 0.1; done; done
for s in A B; do swanctl --load-all --file "$W/$s/swanctl.conf" --uri "unix://$W/$s/vici" >/dev/null 2>&1; done
INIT=$(ip netns exec itmvA timeout 20 swanctl --initiate --child itm --uri "unix://$W/A/vici" 2>&1 | tail -1)
SAS=$(swanctl --list-sas --uri "unix://$W/A/vici" 2>/dev/null)
IKE_OK=false; CHILD_OK=false; PING=false; BGP=null
echo "$SAS" | grep -q ESTABLISHED && IKE_OK=true
echo "$SAS" | grep -q INSTALLED && CHILD_OK=true
IKEALG=$(echo "$SAS" | grep -m1 -oE "(AES|ENCR)[A-Z0-9_/-]+" | head -1)
CHILDALG=$(echo "$SAS" | grep INSTALLED -A1 | grep -oE 'ESP:[A-Z0-9_/-]+' | head -1)
if [ "$RT" = bgp ] && [ "$MODE" = route ]; then
  for s in A B; do
    o=$([ $s = A ] && echo B || echo A); ns=itmv$s
    cat > "$W/$s/bgpd.conf" <<C
router bgp ${ASN[$s]}
 bgp router-id ${T[$s]}
 no bgp ebgp-requires-policy
 neighbor ${T[$o]} remote-as ${ASN[$o]}
 address-family ipv4 unicast
  network ${LN[$s]}
 exit-address-family
C
    mkdir -p "$W/$s/frr"; echo "" > "$W/$s/frr/zebra.conf"; mv "$W/$s/bgpd.conf" "$W/$s/frr/"; chmod 755 "$W"; chown -R frr:frr "$W/$s/frr"
    F="$W/$s/frr"
    ip netns exec $ns unshare -m sh -c "mount -t tmpfs tmpfs /run && mkdir -p /run/frr && chown frr:frr /run/frr && /usr/lib/frr/zebra -d -f $F/zebra.conf -i $F/zebra.pid -z $F/zserv.api --vty_socket $F && /usr/lib/frr/bgpd -d -f $F/bgpd.conf -i $F/bgpd.pid -z $F/zserv.api --vty_socket $F -p 179" >/dev/null 2>&1
  done
  for k in $(seq 60); do
    ip netns exec itmvA vtysh --vty_socket "$W/A/frr" -c "show ip route ${LN[B]}" 2>/dev/null | grep -q "bgp\|B>" && BGP=true && break; sleep 0.5
  done
  [ "$BGP" = null ] && BGP=false
fi
ip netns exec itmvA ping -c 3 -W 1 -I ${L[A]} ${L[B]} >/dev/null 2>&1 && PING=true
printf '{"ike":"%s","esp":"%s","ikeLife":%s,"espLife":%s,"mode":"%s","routing":"%s","ikeEstablished":%s,"childInstalled":%s,"ikeAlg":"%s","childAlg":"%s","pingLanToLan":%s,"bgpRouteLearned":%s}\n' \
  "$IKE" "$ESP" "$IKEL" "$ESPL" "$MODE" "$RT" $IKE_OK $CHILD_OK "$IKEALG" "$CHILDALG" $PING $BGP
