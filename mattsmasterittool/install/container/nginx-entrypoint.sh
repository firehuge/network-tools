#!/bin/sh
# Runs inside the nginx container before nginx starts: self-signed cert unless you supplied mmit.crt/mmit.key,
# and the proxy-key header that proves forwarded CAC headers came from this nginx.
set -e
rm -f /etc/nginx/conf.d/default.conf
D=/etc/ssl/mmit
if [ ! -s "$D/mmit.crt" ] || [ ! -s "$D/mmit.key" ]; then
  command -v openssl >/dev/null || apk add --no-cache openssl >/dev/null
  openssl req -x509 -newkey rsa:3072 -nodes -days 825 -subj "/CN=${MMIT_HOSTNAME}" \
    -addext "subjectAltName=DNS:${MMIT_HOSTNAME}" -keyout "$D/mmit.key" -out "$D/mmit.crt" 2>/dev/null
  chmod 600 "$D/mmit.key"; echo "mmit: generated self-signed certificate for ${MMIT_HOSTNAME}"
fi
if [ -s "$D/cac-ca-bundle.pem" ]; then printf 'ssl_client_certificate %s/cac-ca-bundle.pem;\nssl_verify_client optional;\nssl_verify_depth 4;\n' "$D" > /etc/nginx/mmit-cac-ssl.conf
else : > /etc/nginx/mmit-cac-ssl.conf; fi
i=0; while [ ! -s /data/cac_proxy_key ] && [ $i -lt 30 ]; do sleep 1; i=$((i+1)); done
if [ -s /data/cac_proxy_key ]; then printf 'proxy_set_header X-MMIT-Proxy-Key "%s";\n' "$(cat /data/cac_proxy_key)" > /etc/nginx/mmit-proxy-key.conf
else : > /etc/nginx/mmit-proxy-key.conf; echo "mmit: no proxy key yet; CAC header login disabled until nginx restarts"; fi
