#!/bin/sh
# Runs inside the nginx container before nginx starts: self-signed cert unless you supplied mmit.crt/mmit.key,
# and the proxy-key header that proves forwarded CAC headers came from this nginx.
set -e
rm -f /etc/nginx/conf.d/default.conf
D=/etc/ssl/mmit
# TLS profile (B-20): MMIT_TLS_PROFILE = default | fips | cnsa (install/tls/<profile>.conf, mounted at /etc/nginx/mmit-tls-profiles)
TP="${MMIT_TLS_PROFILE:-default}"
[ -f "/etc/nginx/mmit-tls-profiles/$TP.conf" ] || { echo "mmit: unknown MMIT_TLS_PROFILE '$TP' (default, fips or cnsa)"; exit 1; }
if [ ! -s "$D/mmit.crt" ] || [ ! -s "$D/mmit.key" ]; then
  command -v openssl >/dev/null || apk add --no-cache openssl >/dev/null
  KEY="-newkey rsa:3072"; [ "$TP" = cnsa ] && KEY="-newkey ec -pkeyopt ec_paramgen_curve:secp384r1 -sha384"
  openssl req -x509 $KEY -nodes -days 825 -subj "/CN=${MMIT_HOSTNAME}" \
    -addext "subjectAltName=DNS:${MMIT_HOSTNAME}" -keyout "$D/mmit.key" -out "$D/mmit.crt" 2>/dev/null
  chmod 600 "$D/mmit.key"; echo "mmit: generated self-signed certificate for ${MMIT_HOSTNAME}"
fi
[ "$TP" = default ] || command -v openssl >/dev/null || apk add --no-cache openssl >/dev/null   # only a non-default profile needs openssl here
sh /etc/nginx/mmit-tls-profiles/check-cert.sh "$TP" "$D/mmit.crt" || { echo "mmit: the certificate in $D does not fit the $TP TLS profile; nginx not started"; exit 1; }
cp "/etc/nginx/mmit-tls-profiles/$TP.conf" /etc/nginx/mmit-tls.conf; echo "mmit: nginx TLS profile $TP"
if [ -s "$D/cac-ca-bundle.pem" ]; then printf 'ssl_client_certificate %s/cac-ca-bundle.pem;\nssl_verify_client optional;\nssl_verify_depth 4;\n' "$D" > /etc/nginx/mmit-cac-ssl.conf
else : > /etc/nginx/mmit-cac-ssl.conf; fi
i=0; while [ ! -s /data/cac_proxy_key ] && [ $i -lt 30 ]; do sleep 1; i=$((i+1)); done
if [ -s /data/cac_proxy_key ]; then printf 'proxy_set_header X-MMIT-Proxy-Key "%s";\n' "$(cat /data/cac_proxy_key)" > /etc/nginx/mmit-proxy-key.conf
else : > /etc/nginx/mmit-proxy-key.conf; echo "mmit: no proxy key yet; CAC header login disabled until nginx restarts"; fi
