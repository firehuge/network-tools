#!/bin/sh
# Usage: check-cert.sh <default|fips|cnsa> <certificate.pem>
# Exit 0 when the certificate can serve the nginx TLS profile (install/tls/<profile>.conf), 1 with the reason when it cannot, 2 on bad usage.
#   default: anything.   fips: RSA >= 2048 or ECDSA P-256/P-384/P-521, signature not MD5/SHA-1.
#   cnsa:    ECDSA P-384 or RSA >= 3072, signature SHA-384 or SHA-512.
set -eu
P="${1:-}"; C="${2:-}"
case "$P" in default|fips|cnsa) ;; *) echo "usage: $0 <default|fips|cnsa> <certificate.pem>" >&2; exit 2 ;; esac
[ -r "$C" ] || { echo "cannot read $C" >&2; exit 2; }
[ "$P" = default ] && exit 0
T="$(openssl x509 -in "$C" -noout -text)"
alg="$(printf '%s\n' "$T" | sed -n 's/^ *Public Key Algorithm: //p' | head -1)"
sig="$(printf '%s\n' "$T" | sed -n 's/^ *Signature Algorithm: //p' | head -1 | tr 'A-Z' 'a-z')"
bits="$(printf '%s\n' "$T" | sed -n 's/^ *Public-Key: (\([0-9]*\) bit).*/\1/p' | head -1)"
curve="$(printf '%s\n' "$T" | sed -n 's/^ *ASN1 OID: //p; s/^ *NIST CURVE: //p' | tr '\n' ' ')"
fail() { echo "certificate does not fit the $P TLS profile: $1" >&2; exit 1; }
case "$sig" in *md5*|*sha1*) fail "signature algorithm $sig is not approved" ;; esac
if [ "$alg" = rsaEncryption ]; then
  need=2048; [ "$P" = cnsa ] && need=3072
  [ "${bits:-0}" -ge "$need" ] || fail "RSA key is ${bits:-?} bits, need $need or more"
elif [ "$alg" = id-ecPublicKey ]; then
  if [ "$P" = cnsa ]; then case "$curve" in *secp384r1*|*P-384*) ;; *) fail "EC curve ($curve) is not P-384" ;; esac
  else case "$curve" in *prime256v1*|*P-256*|*secp384r1*|*P-384*|*secp521r1*|*P-521*) ;; *) fail "EC curve ($curve) is not P-256/P-384/P-521" ;; esac; fi
else fail "public key type ${alg:-unknown} is not RSA or ECDSA"; fi
if [ "$P" = cnsa ]; then case "$sig" in *sha384*|*sha512*) ;; *) fail "signature algorithm $sig is not SHA-384 or SHA-512" ;; esac; fi
echo "certificate fits the $P TLS profile ($alg ${bits:-?} bit, $sig)"
