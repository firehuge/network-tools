#!/bin/bash
# ctr.sh: smoke test of install/container/install-container.sh. usage: ctr.sh podman|docker-sudo
set -u
ENG=${1:-podman}; N=mmit-smoke-ctr; PORT=18238; T=/tmp/mmitctr
if [ "$ENG" = docker-sudo ]; then E="sudo -n docker"; ENGARG=docker; SUDO="sudo -n"; else E=podman; ENGARG=podman; SUDO=""; fi
echo "== host $(hostname) engine $($E --version)"
ss -ltn | grep -q ":$PORT " && { echo "port busy: abort"; exit 3; }
$E container exists $N 2>/dev/null && { echo "leftover container: abort"; exit 3; }
$E images -q | sort -u > $T.img0; $E volume ls -q | sort > $T.vol0; $E ps -a --format '{{.Names}}' | sort > $T.ctr0
rm -rf $T; mkdir -p $T; tar xzf /tmp/mmit-smoke.tgz -C $T
T0=$(date +%s)
$SUDO bash $T/install/container/install-container.sh --accept-license --engine $ENGARG --name $N --port $PORT 2>&1 | tail -3; echo "installer finished in $(( $(date +%s)-T0 )) s"
echo "container: $($E inspect -f '{{.State.Status}} health={{.State.Health.Status}} user={{.Config.User}}' $N 2>/dev/null); id -u inside: $($E exec $N id -u)"
echo "== smoke"; python3 /tmp/smoke.py http://127.0.0.1:$PORT; echo "smoke exit $?"
echo "tracebacks: $($E logs $N 2>&1 | grep -ci traceback)"
echo "== teardown"
$SUDO bash $T/install/container/install-container.sh --uninstall --engine $ENGARG --name $N --purge-data
comm -13 $T.img0 <($E images -q | sort -u) | xargs -r $E rmi -f >/dev/null 2>&1
PSNOW=$($E ps -a --format '{{.Names}}' | sort); PSOLD=$(cat $T.ctr0)
echo "after: container=$($E container exists $N && echo PRESENT || echo gone) new-images=$(comm -13 $T.img0 <($E images -q | sort -u) | wc -l) new-volumes=$(comm -13 $T.vol0 <($E volume ls -q | sort) | wc -l) other-containers-unchanged=$([ "$PSNOW" = "$PSOLD" ] && echo yes || echo NO) port=$(ss -ltn | grep -c ":$PORT ")"
rm -rf $T $T.*
echo "== done"
