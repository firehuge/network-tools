#!/bin/bash
# lin.sh: smoke test of install/server/install.sh (standalone) in an isolated prefix/service/port, then full uninstall. No secrets.
set -u
P=/opt/mmit-smoke; S=mmit-smoke; PORT=18237; T=/tmp/mmitsmoke
echo "== host $(hostname) $(. /etc/os-release; echo $PRETTY_NAME)"
ss -ltn | grep -q ":$PORT " && { echo "port $PORT busy: abort"; exit 3; }
if [ -e $P ] || [ -e /etc/systemd/system/$S.service ]; then echo "leftover smoke install: abort"; exit 3; fi
id mmit >/dev/null 2>&1 && { echo "user mmit already exists: abort (not ours to remove)"; exit 3; }
pk() { if command -v dpkg-query >/dev/null; then dpkg-query -W -f '${Package}\n' | sort; else rpm -qa --qf '%{NAME}\n' | sort; fi; }
pk > $T.pk0
rm -rf $T; mkdir -p $T; tar xzf /tmp/mmit-smoke.tgz -C $T; echo "package VERSION $(cat $T/VERSION)"
START=$(date '+%Y-%m-%d %H:%M:%S'); T0=$(date +%s)
sudo -n bash $T/install/server/install.sh --accept-license --standalone --port $PORT --prefix $P --service $S > $T.install.log 2>&1; echo "installer exit $? in $(( $(date +%s)-T0 )) s"; grep -E "^MMIT install|Health:|running at|ERROR|rror:" $T.install.log | tail -5
pk > $T.pk1; NEW=$(comm -13 $T.pk0 $T.pk1 | tr '\n' ' '); echo "packages newly installed: ${NEW:-none}"
MP=$(systemctl show -p MainPID --value $S)
echo "service: $(systemctl is-active $S) user=$(ps -o user= -p $MP) uid=$(ps -o uid= -p $MP | tr -d ' ') listen=$(ss -ltn | grep ":$PORT " | awk '{print $4}')"
echo "== smoke"; python3 /tmp/smoke.py http://127.0.0.1:$PORT; echo "smoke exit $?"
echo "tracebacks: $(sudo -n journalctl -u $S --since "$START" --no-pager | grep -ci traceback)"
echo "== uninstall"
sudo -n bash $T/install/server/install.sh --uninstall --prefix $P --service $S --purge-data 2>&1 | tail -2
echo "after: dir=$([ -e $P ] && echo PRESENT || echo gone) unit=$([ -e /etc/systemd/system/$S.service ] && echo PRESENT || echo gone) loaded=$(systemctl list-units --all --no-legend $S.service | wc -l) user-mmit=$(id mmit >/dev/null 2>&1 && echo PRESENT || echo gone) port=$(ss -ltn | grep -c ":$PORT ") data-copies=$(ls -d $P.data-* 2>/dev/null | wc -l)"
if [ -n "$NEW" ]; then if command -v apt-get >/dev/null; then sudo -n apt-get remove -y -q $NEW >/dev/null 2>&1; else sudo -n dnf remove -y -q $NEW >/dev/null 2>&1; fi; echo "removed test-only packages: $NEW"; fi
rm -rf $T $T.*
echo "== done"
