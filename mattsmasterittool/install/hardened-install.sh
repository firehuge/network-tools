#!/usr/bin/env bash
# MMIT hardened host install profile: one-command, least-privilege, STIG-baseline install for
# Rocky Linux 9/10, RHEL 9 and Ubuntu 22.04/24.04 (other Debian/RHEL-family releases are allowed with a warning).
#
#   Preview everything without touching the host (no root needed):
#     bash install/hardened-install.sh --dry-run --port 8443 --user mmit --tls-profile fips --evidence-out /tmp/mmit-evidence
#   Install (base install + hardening + evidence bundle):
#     sudo MMIT_ACCEPT_LICENSE=yes bash install/hardened-install.sh --port 8443 --tls-profile fips --evidence-out /root/mmit-evidence
#   Also reachable as: sudo bash install/install.sh --hardened ...
#
# Options:
#   --port N                 HTTPS port nginx listens on (default 8443; 443 allowed). The app itself stays on 127.0.0.1:8080.
#   --user NAME              non-root service account (default mmit), created as a system user with a nologin shell
#   --tls-profile NAME       nginx TLS profile: default | fips | cnsa (default fips)
#   --data-dir DIR           MMIT data folder (default /opt/mmit/data), must be under /opt, /srv or /var/lib
#   --evidence-out DIR       write the evidence bundle (JSON + HTML) and the rendered configs here
#   --dry-run                render all configs, print planned actions, write evidence; never mutates the host
#   --skip-base-install      only apply the hardening profile to an existing MMIT install in /opt/mmit
#   --skip-openscap          do not run the OpenSCAP scan for the evidence bundle
#   --accept-license         passed to the base installer (install/LEGAL_NOTICE.txt)
#   -h, --help
#
# Firewall rule: a port is opened ONLY for the configured MMIT HTTPS port and ONLY when ufw / firewalld is already
# active. SSH and management access are never touched and no management-interface ACLs are added.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; SRC="$(cd "$HERE/.." && pwd)"; SRV="$HERE/server"
PORT=8443; SVC_USER=mmit; TLS_PROFILE=fips; DATA_DIR=/opt/mmit/data; EVIDENCE_OUT=""; DRY=0; SKIP_BASE=0; SKIP_OSCAP=0; ACCEPT=0
APP=/opt/mmit; APP_PORT=8080
die() { echo "hardened-install: $*" >&2; exit 1; }
need_val() { [ $# -ge 2 ] && [ -n "$2" ] || die "$1 needs a value"; }
while [ $# -gt 0 ]; do
  case "$1" in
    --port) need_val "$@"; PORT="$2"; shift ;;
    --user) need_val "$@"; SVC_USER="$2"; shift ;;
    --tls-profile) need_val "$@"; TLS_PROFILE="$2"; shift ;;
    --data-dir) need_val "$@"; DATA_DIR="$2"; shift ;;
    --evidence-out) need_val "$@"; EVIDENCE_OUT="$2"; shift ;;
    --dry-run) DRY=1 ;;
    --skip-base-install) SKIP_BASE=1 ;;
    --skip-openscap) SKIP_OSCAP=1 ;;
    --accept-license) ACCEPT=1 ;;
    --hardened) ;;   # accepted so "install.sh --hardened ..." can pass its arguments straight through
    -h|--help) awk 'NR == 1 { next } /^#/ { print; next } { exit }' "$0"; exit 0 ;;
    *) die "unknown option: $1 (see --help)" ;;
  esac; shift
done

# ---- validation (before anything is read or written) ----
[[ "$PORT" =~ ^[0-9]{1,5}$ ]] || die "--port must be a number"
PORT=$((10#$PORT))
[ "$PORT" -ge 1 ] && [ "$PORT" -le 65535 ] || die "--port must be 1-65535"
if [ "$PORT" -lt 1024 ] && [ "$PORT" != 443 ]; then
  die "--port $PORT is a privileged port; use 443 or a port between 1024 and 65535"
fi
[ "$PORT" != "$APP_PORT" ] || die "--port must not be $APP_PORT (reserved for the local app listener)"
[[ "$SVC_USER" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] || die "--user must be a lowercase system user name (letters, digits, _ or -)"
case "$SVC_USER" in root|daemon|bin|sys|nobody|www-data|nginx) die "--user must be a dedicated non-root service account, not '$SVC_USER'" ;; esac
case "$TLS_PROFILE" in default|fips|cnsa) ;; *) die "--tls-profile must be default, fips or cnsa" ;; esac
check_path() {  # name value allowed-prefix-regex
  local n="$1" v="$2"
  [[ "$v" =~ ^/[A-Za-z0-9._/-]+$ ]] || die "$n must be an absolute path of letters, digits, . _ - and /"
  case "$v/" in *"/../"*|*"/./"*|*"//"*) die "$n must not contain '.', '..' or empty path components" ;; esac
}
check_path --data-dir "$DATA_DIR"; DATA_DIR="${DATA_DIR%/}"
case "$DATA_DIR" in /opt/?*|/srv/?*|/var/lib/?*) ;; *) die "--data-dir must be under /opt, /srv or /var/lib" ;; esac
if [ -n "$EVIDENCE_OUT" ]; then check_path --evidence-out "$EVIDENCE_OUT"; EVIDENCE_OUT="${EVIDENCE_OUT%/}"; [ -n "$EVIDENCE_OUT" ] || EVIDENCE_OUT=/
  case "$EVIDENCE_OUT" in /|/etc|/etc/*|/usr|/usr/*|/boot|/boot/*|/bin|/sbin|/lib|/proc|/sys|/dev) die "--evidence-out must not be a system folder" ;; esac
fi

# ---- OS detection ----
OS_ID=unknown; OS_VER=""; OS_LIKE=""; OS_PRETTY=unknown
if [ -r /etc/os-release ]; then
  OS_ID="$(. /etc/os-release; echo "${ID:-unknown}")"; OS_VER="$(. /etc/os-release; echo "${VERSION_ID:-}")"
  OS_LIKE="$(. /etc/os-release; echo "${ID_LIKE:-}")"; OS_PRETTY="$(. /etc/os-release; echo "${PRETTY_NAME:-unknown}")"
fi
OS_MAJOR="${OS_VER%%.*}"; FAMILY=unknown; SUPPORTED=no
case "$OS_ID" in
  rocky|rhel|almalinux|centos|ol|fedora) FAMILY=rhel ;;
  ubuntu|debian) FAMILY=debian ;;
  *) case " $OS_LIKE " in *" rhel "*|*" fedora "*|*" centos "*) FAMILY=rhel ;; *" debian "*|*" ubuntu "*) FAMILY=debian ;; esac ;;
esac
case "$OS_ID:$OS_MAJOR" in rocky:9|rocky:10|rhel:9|ubuntu:22|ubuntu:24) SUPPORTED=yes ;; esac
NGINX_SITE=/etc/nginx/sites-available/mmit; [ "$FAMILY" = rhel ] && NGINX_SITE=/etc/nginx/conf.d/mmit.conf

# ---- render configs into a staging folder (never the host, in dry-run) ----
STAGE=""; TMPSTAGE=""
if [ -n "$EVIDENCE_OUT" ]; then STAGE="$EVIDENCE_OUT/rendered-configs"; mkdir -p "$STAGE"
else TMPSTAGE="$(mktemp -d)"; STAGE="$TMPSTAGE"; trap 'rm -rf "$TMPSTAGE"' EXIT; fi
sed -e "s/^User=.*/User=$SVC_USER/" -e "s/^Group=.*/Group=$SVC_USER/" \
    -e "s#^ReadWritePaths=.*#ReadWritePaths=$DATA_DIR /var/log/mmit#" "$SRV/mmit-hardened.conf" > "$STAGE/10-mmit-hardened.conf"
if [ "$DATA_DIR" != "$APP/data" ]; then printf 'Environment=ITOPS_DB=%s/itops.db\n' "$DATA_DIR" >> "$STAGE/10-mmit-hardened.conf"; fi
cp "$SRV/99-mmit-stig.conf" "$STAGE/99-mmit-stig.conf"
sed -e "s#/opt/mmit/data#$DATA_DIR#g" "$SRV/99-mmit-audit.rules" > "$STAGE/99-mmit-audit.rules"
if ! grep -q -- "-w $NGINX_SITE " "$STAGE/99-mmit-audit.rules"; then printf -- '-w %s -p wa -k mmit_nginx\n' "$NGINX_SITE" >> "$STAGE/99-mmit-audit.rules"; fi
sed -e "s/@@HTTPS_PORT@@/$PORT/g" -e "s/@@APP_PORT@@/$APP_PORT/g" -e "s/@@TLS_PROFILE@@/$TLS_PROFILE/g" \
    "$SRV/nginx-mmit-hardened.conf.template" > "$STAGE/nginx-mmit-hardened.conf"
cp "$HERE/tls/$TLS_PROFILE.conf" "$STAGE/mmit-tls.conf"
chmod 0644 "$STAGE"/*

echo "MMIT hardened host profile"
echo "  os: $OS_PRETTY (family=$FAMILY, supported=$SUPPORTED)"
echo "  https port: $PORT   service user: $SVC_USER   tls profile: $TLS_PROFILE   data dir: $DATA_DIR"
echo "  rendered configs: $STAGE"
PLAN=(
  "ensure system user/group $SVC_USER (system account, nologin shell)"
  "$( [ "$SKIP_BASE" = 1 ] && echo "skip base install (--skip-base-install)" || echo "run base installer install/server/install.sh --tls-profile $TLS_PROFILE (app on 127.0.0.1:$APP_PORT)")"
  "install systemd drop-in /etc/systemd/system/mmit.service.d/10-mmit-hardened.conf"
  "install sysctl drop-in /etc/sysctl.d/99-mmit-stig.conf and apply it (sysctl --system)"
  "install audit rules /etc/audit/rules.d/99-mmit-audit.rules and load them when auditd is present"
  "install nginx site $NGINX_SITE listening on $PORT (TLS profile $TLS_PROFILE) and reload nginx after nginx -t"
  "write /etc/mmit/hardened-profile.env"
  "permissions: $APP and $DATA_DIR 0750; DB / env / secrets 0640; TLS private keys 0600"
  "firewall: open only tcp/$PORT, and only if ufw or firewalld is already active (SSH / management access untouched)"
  "collect evidence bundle${EVIDENCE_OUT:+ into $EVIDENCE_OUT}"
)
echo "Planned actions:"; for p in "${PLAN[@]}"; do echo "  - $p"; done

py() { for c in python3 python3.13 python3.12 python3.11; do command -v "$c" >/dev/null && { echo "$c"; return; }; done; return 1; }
run_evidence() {  # $1 = mode
  local PY; PY="$(py)" || { echo "  (python3 not found: evidence bundle skipped)"; return 0; }
  [ -n "$EVIDENCE_OUT" ] || { echo "  (no --evidence-out: evidence bundle skipped)"; return 0; }
  local args=(--evidence-out "$EVIDENCE_OUT" --config-dir "$STAGE" --mode "$1" --port "$PORT" --user "$SVC_USER"
              --tls-profile "$TLS_PROFILE" --data-dir "$DATA_DIR" --os-id "$OS_ID" --os-version "$OS_VER" --os-pretty "$OS_PRETTY")
  [ "$SKIP_OSCAP" = 1 ] && args+=(--skip-openscap)
  "$PY" "$SRC/scripts/hardened_host_evidence.py" "${args[@]}"
}

if [ "$DRY" = 1 ]; then
  echo "Dry run: nothing on this host was changed."
  run_evidence dry_run
  exit 0
fi

# ---- real install ----
[ "$(id -u)" = 0 ] || die "run with sudo (or use --dry-run to preview)"
[ "$FAMILY" != unknown ] || die "unsupported OS: need a Debian/Ubuntu or RHEL-family host"
[ "$SUPPORTED" = yes ] || echo "  warning: $OS_PRETTY is not in the tested list (Rocky 9/10, RHEL 9, Ubuntu 22.04/24.04); continuing"
NOLOGIN=/usr/sbin/nologin; [ -x "$NOLOGIN" ] || NOLOGIN=/sbin/nologin
getent group "$SVC_USER" >/dev/null || groupadd --system "$SVC_USER"
id "$SVC_USER" &>/dev/null || useradd --system --gid "$SVC_USER" --home-dir "$APP" --no-create-home --shell "$NOLOGIN" "$SVC_USER"
if [ "$SKIP_BASE" != 1 ]; then
  BASE_ARGS=(--tls-profile "$TLS_PROFILE"); [ "$ACCEPT" = 1 ] && BASE_ARGS+=(--accept-license)
  bash "$SRV/install.sh" "${BASE_ARGS[@]}"
fi
[ -d "$APP" ] || die "$APP not found after the base install"
if [ "$SVC_USER" != mmit ]; then
  sed -i -e "s/^User=mmit$/User=$SVC_USER/" -e "s/^Group=.*/Group=$SVC_USER/" /etc/systemd/system/mmit.service
  grep -q '^Group=' /etc/systemd/system/mmit.service || sed -i "/^User=$SVC_USER$/a Group=$SVC_USER" /etc/systemd/system/mmit.service
fi
mkdir -p "$DATA_DIR" /var/log/mmit /etc/mmit
if [ "$DATA_DIR" != "$APP/data" ] && [ -d "$APP/data" ] && [ ! -e "$DATA_DIR/itops.db" ]; then
  cp -a "$APP/data/." "$DATA_DIR/"
fi
chown -R "$SVC_USER:$SVC_USER" "$APP" "$DATA_DIR" /var/log/mmit
chmod 0750 "$APP" "$DATA_DIR" /var/log/mmit
find "$DATA_DIR" -type f \( -name '*.db' -o -name '*.db-*' -o -name '*.env' -o -name '*secret*' -o -name '*password*' \) -exec chmod 0640 {} +
find "$DATA_DIR" -type f \( -name '*.key' -o -name '*.pem' -o -name '*_key' \) -exec chmod 0600 {} +
chown -R root:"$SVC_USER" /etc/mmit; chmod 0750 /etc/mmit
umask 027
cat > /etc/mmit/hardened-profile.env <<EOF
# Written by install/hardened-install.sh
MMIT_HARDENED=1
MMIT_HTTPS_PORT=$PORT
MMIT_SERVICE_USER=$SVC_USER
MMIT_TLS_PROFILE=$TLS_PROFILE
MMIT_DATA_DIR=$DATA_DIR
EOF
chmod 0640 /etc/mmit/hardened-profile.env
[ -f /etc/ssl/mmit/mmit.key ] && chmod 0600 /etc/ssl/mmit/mmit.key
[ -f /etc/ssl/mmit/mmit.crt ] && chmod 0644 /etc/ssl/mmit/mmit.crt

install -d -m 0755 /etc/systemd/system/mmit.service.d
install -m 0644 "$STAGE/10-mmit-hardened.conf" /etc/systemd/system/mmit.service.d/10-mmit-hardened.conf
install -d -m 0755 /etc/sysctl.d
install -m 0644 "$STAGE/99-mmit-stig.conf" /etc/sysctl.d/99-mmit-stig.conf
sysctl --system >/dev/null 2>&1 || echo "  warning: sysctl --system reported errors (some keys may not exist on this kernel)"
if [ -d /etc/audit/rules.d ] || command -v auditctl >/dev/null; then
  install -d -m 0750 /etc/audit/rules.d
  install -m 0640 "$STAGE/99-mmit-audit.rules" /etc/audit/rules.d/99-mmit-audit.rules
  if command -v augenrules >/dev/null; then augenrules --load >/dev/null 2>&1 || echo "  warning: augenrules --load failed (reboot to load audit rules)"; fi
else echo "  auditd not installed: audit rules kept in the evidence bundle only"; fi

if command -v nginx >/dev/null; then
  install -m 0644 "$STAGE/mmit-tls.conf" /etc/nginx/mmit-tls.conf
  [ -f /etc/nginx/mmit-proxy-key.conf ] || { : > /etc/nginx/mmit-proxy-key.conf; chmod 640 /etc/nginx/mmit-proxy-key.conf; }
  [ -f /etc/nginx/mmit-cac-ssl.conf ] || : > /etc/nginx/mmit-cac-ssl.conf
  install -d -m 0755 "$(dirname "$NGINX_SITE")"
  [ -f "$NGINX_SITE" ] && cp -a "$NGINX_SITE" "$NGINX_SITE.pre-hardened"
  install -m 0644 "$STAGE/nginx-mmit-hardened.conf" "$NGINX_SITE"
  [ "$NGINX_SITE" = /etc/nginx/sites-available/mmit ] && ln -sf "$NGINX_SITE" /etc/nginx/sites-enabled/mmit
  if command -v setsebool >/dev/null; then setsebool -P httpd_can_network_connect 1 || true; fi
  if nginx -t 2>/dev/null; then systemctl reload nginx 2>/dev/null || systemctl restart nginx 2>/dev/null || true
  else
    echo "  ERROR: nginx -t failed; restoring previous site"; nginx -t || true
    if [ -f "$NGINX_SITE.pre-hardened" ]; then cp -a "$NGINX_SITE.pre-hardened" "$NGINX_SITE"; else rm -f "$NGINX_SITE"; fi
    exit 1
  fi
else echo "  nginx not installed: nginx config kept in the evidence bundle only"; fi

# Firewall: only the MMIT HTTPS port, only when a firewall is already active. Never SSH / management rules.
if command -v firewall-cmd >/dev/null && firewall-cmd --state >/dev/null 2>&1; then
  firewall-cmd -q --permanent --add-port="$PORT/tcp" && firewall-cmd -q --reload && echo "  firewalld: opened tcp/$PORT"
elif command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q "Status: active"; then
  ufw allow "$PORT/tcp" >/dev/null && echo "  ufw: opened tcp/$PORT"
else echo "  no active firewall: no firewall rules changed"; fi

systemctl daemon-reload
systemctl enable mmit >/dev/null 2>&1 || true
systemctl restart mmit
code=000
for i in $(seq 1 45); do code=$(curl -sL -o /dev/null -w "%{http_code}" "http://127.0.0.1:$APP_PORT/login" || true); [ "$code" = 200 ] && break; sleep 2; done
echo "Health: app HTTP $code; service mmit: $(systemctl is-active mmit); runs as $(systemctl show -p User --value mmit)"
run_evidence applied
[ "$code" = 200 ] || { echo "ERROR: MMIT did not answer HTTP 200 after hardening. See: journalctl -u mmit -n 40"; exit 1; }
echo "MMIT hardened profile applied: https://$(hostname -f 2>/dev/null || hostname):$PORT/"
